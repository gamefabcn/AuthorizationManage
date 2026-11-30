//! Lifts x86-64 machine code (decoded via `iced-x86`) into `aegis-common` 48-opcode VM IR.

use aegis_common::vm_isa::*;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub enum VmIr {
    Nop,
    Exit,
    MovRegImm64(u8, u64),
    MovRegImm32(u8, u32),
    MovRegReg64(u8, u8),
    MovRegReg32(u8, u8),
    AddRegReg64(u8, u8),
    AddRegReg32(u8, u8),
    AddRegImm64(u8, u64),
    AddRegImm32(u8, u32),
    SubRegReg64(u8, u8),
    SubRegReg32(u8, u8),
    SubRegImm64(u8, u64),
    SubRegImm32(u8, u32),
    ImulRegReg64(u8, u8),
    ImulRegReg32(u8, u8),
    ImulRegImm32(u8, u8, i32),
    XorRegReg64(u8, u8),
    XorRegReg32(u8, u8),
    XorRegImm32(u8, u32),
    XorRegImm64(u8, u64),
    AndRegReg64(u8, u8),
    AndRegReg32(u8, u8),
    AndRegImm32(u8, u32),
    OrRegReg64(u8, u8),
    OrRegReg32(u8, u8),
    OrRegImm32(u8, u32),
    ShlRegImm(u8, bool, u8),
    ShrRegImm(u8, bool, u8),
    SarRegImm(u8, bool, u8),
    RolRegImm(u8, bool, u8),
    RorRegImm(u8, bool, u8),
    ShiftRegCl(u8, u8, bool),
    NegReg(u8, bool),
    NotReg(u8, bool),
    MovzxReg(u8, u8, u8),
    MovsxReg(u8, u8, u8, bool),
    Cmovcc(u8, u8, u8, bool),
    Setcc(u8, u8),
    CmpRegReg(u8, u8, bool),
    TestRegReg(u8, u8, bool),
    CmpRegImm(u8, bool, i32),
    TestRegImm(u8, u8, u32),
    PushReg(u8),
    PopReg(u8),
    PushImm32(i32),
    /// Target is an index into the `Vec<VmIr>` list (resolved to bytecode offset during encoding).
    Jmp(usize),
    Jcc(u8, usize),
    MemOp {
        kind: u8,
        reg: u8,
        base: u8,
        index: u8,
        scale: u8,
        disp: i32,
        imm32: Option<u32>,
    },
}

#[derive(Debug)]
pub enum LiftError {
    UnsupportedInstruction { rva: u64, detail: String },
    OutOfRegionBranch { rva: u64, target: u64 },
}

impl std::fmt::Display for LiftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LiftError::UnsupportedInstruction { rva, detail } => {
                write!(f, "unsupported x64 instruction at RVA {:#x}: {}", rva, detail)
            }
            LiftError::OutOfRegionBranch { rva, target } => {
                write!(
                    f,
                    "branch at RVA {:#x} jumps outside VM region to {:#x}",
                    rva, target
                )
            }
        }
    }
}

impl std::error::Error for LiftError {}

/// Maps an `iced-x86` 64-bit or 32-bit GPR to `(reg_index 0..15, is_64bit)`.
fn map_gpr(reg: Register) -> Option<(u8, bool)> {
    match reg {
        Register::RAX => Some((0, true)),
        Register::RCX => Some((1, true)),
        Register::RDX => Some((2, true)),
        Register::RBX => Some((3, true)),
        Register::RSP => Some((4, true)),
        Register::RBP => Some((5, true)),
        Register::RSI => Some((6, true)),
        Register::RDI => Some((7, true)),
        Register::R8 => Some((8, true)),
        Register::R9 => Some((9, true)),
        Register::R10 => Some((10, true)),
        Register::R11 => Some((11, true)),
        Register::R12 => Some((12, true)),
        Register::R13 => Some((13, true)),
        Register::R14 => Some((14, true)),
        Register::R15 => Some((15, true)),

        Register::EAX => Some((0, false)),
        Register::ECX => Some((1, false)),
        Register::EDX => Some((2, false)),
        Register::EBX => Some((3, false)),
        Register::ESP => Some((4, false)),
        Register::EBP => Some((5, false)),
        Register::ESI => Some((6, false)),
        Register::EDI => Some((7, false)),
        Register::R8D => Some((8, false)),
        Register::R9D => Some((9, false)),
        Register::R10D => Some((10, false)),
        Register::R11D => Some((11, false)),
        Register::R12D => Some((12, false)),
        Register::R13D => Some((13, false)),
        Register::R14D => Some((14, false)),
        Register::R15D => Some((15, false)),
        _ => None,
    }
}

/// Maps 8-bit low or 16-bit sub-registers to `(reg_index 0..15, bit_width)`.
fn map_sub_gpr(reg: Register) -> Option<(u8, u8)> {
    match reg {
        Register::AL => Some((0, 8)),
        Register::CL => Some((1, 8)),
        Register::DL => Some((2, 8)),
        Register::BL => Some((3, 8)),
        Register::SPL => Some((4, 8)),
        Register::BPL => Some((5, 8)),
        Register::SIL => Some((6, 8)),
        Register::DIL => Some((7, 8)),
        Register::R8L => Some((8, 8)),
        Register::R9L => Some((9, 8)),
        Register::R10L => Some((10, 8)),
        Register::R11L => Some((11, 8)),
        Register::R12L => Some((12, 8)),
        Register::R13L => Some((13, 8)),
        Register::R14L => Some((14, 8)),
        Register::R15L => Some((15, 8)),

        Register::AX => Some((0, 16)),
        Register::CX => Some((1, 16)),
        Register::DX => Some((2, 16)),
        Register::BX => Some((3, 16)),
        Register::SP => Some((4, 16)),
        Register::BP => Some((5, 16)),
        Register::SI => Some((6, 16)),
        Register::DI => Some((7, 16)),
        Register::R8W => Some((8, 16)),
        Register::R9W => Some((9, 16)),
        Register::R10W => Some((10, 16)),
        Register::R11W => Some((11, 16)),
        Register::R12W => Some((12, 16)),
        Register::R13W => Some((13, 16)),
        Register::R14W => Some((14, 16)),
        Register::R15W => Some((15, 16)),
        _ => None,
    }
}

fn map_mem_operands(instr: &Instruction) -> Option<(u8, u8, u8, i32)> {
    let base = if instr.memory_base() == Register::None {
        0xFF
    } else {
        let (r, is_64) = map_gpr(instr.memory_base())?;
        if !is_64 {
            return None;
        }
        r
    };
    let index = if instr.memory_index() == Register::None {
        0xFF
    } else {
        let (r, is_64) = map_gpr(instr.memory_index())?;
        if !is_64 {
            return None;
        }
        r
    };
    let scale = instr.memory_index_scale() as u8;
    let disp = instr.memory_displacement64() as i64 as i32;
    Some((base, index, scale, disp))
}

fn map_jcc_cond(m: Mnemonic) -> Option<u8> {
    match m {
        Mnemonic::Je => Some(COND_E),
        Mnemonic::Jne => Some(COND_NE),
        Mnemonic::Jl => Some(COND_L),
        Mnemonic::Jge => Some(COND_GE),
        Mnemonic::Jle => Some(COND_LE),
        Mnemonic::Jg => Some(COND_G),
        Mnemonic::Jb => Some(COND_B),
        Mnemonic::Jae => Some(COND_AE),
        Mnemonic::Jbe => Some(COND_BE),
        Mnemonic::Ja => Some(COND_A),
        Mnemonic::Js => Some(COND_S),
        Mnemonic::Jns => Some(COND_NS),
        _ => None,
    }
}

fn map_cmov_cond(m: Mnemonic) -> Option<u8> {
    match m {
        Mnemonic::Cmove => Some(COND_E),
        Mnemonic::Cmovne => Some(COND_NE),
        Mnemonic::Cmovl => Some(COND_L),
        Mnemonic::Cmovge => Some(COND_GE),
        Mnemonic::Cmovle => Some(COND_LE),
        Mnemonic::Cmovg => Some(COND_G),
        Mnemonic::Cmovb => Some(COND_B),
        Mnemonic::Cmovae => Some(COND_AE),
        Mnemonic::Cmovbe => Some(COND_BE),
        Mnemonic::Cmova => Some(COND_A),
        Mnemonic::Cmovs => Some(COND_S),
        Mnemonic::Cmovns => Some(COND_NS),
        _ => None,
    }
}

fn map_setcc_cond(m: Mnemonic) -> Option<u8> {
    match m {
        Mnemonic::Sete => Some(COND_E),
        Mnemonic::Setne => Some(COND_NE),
        Mnemonic::Setl => Some(COND_L),
        Mnemonic::Setge => Some(COND_GE),
        Mnemonic::Setle => Some(COND_LE),
        Mnemonic::Setg => Some(COND_G),
        Mnemonic::Setb => Some(COND_B),
        Mnemonic::Setae => Some(COND_AE),
        Mnemonic::Setbe => Some(COND_BE),
        Mnemonic::Seta => Some(COND_A),
        Mnemonic::Sets => Some(COND_S),
        Mnemonic::Setns => Some(COND_NS),
        _ => None,
    }
}

/// Lifts raw x86-64 bytes starting at `base_rva` into a sequence of `VmIr` ending with `VmIr::Exit`.
pub fn lift_x64_region(code: &[u8], base_rva: u64) -> Result<Vec<VmIr>, LiftError> {
    let mut decoder = Decoder::with_ip(64, code, base_rva, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        instructions.push(decoder.decode());
    }

    let end_rva = base_rva + code.len() as u64;
    let mut rva_to_ir_idx: HashMap<u64, usize> = HashMap::new();
    let mut ir_list: Vec<VmIr> = Vec::with_capacity(instructions.len() + 1);
    let mut pending_branches: Vec<(usize, u64, u64)> = Vec::new();

    for instr in &instructions {
        let cur_ir_idx = ir_list.len();
        rva_to_ir_idx.insert(instr.ip(), cur_ir_idx);
        let m = instr.mnemonic();

        if let Some(cond) = map_jcc_cond(m) {
            let target = instr.near_branch64();
            pending_branches.push((cur_ir_idx, instr.ip(), target));
            ir_list.push(VmIr::Jcc(cond, 0));
            continue;
        }

        if let Some(cond) = map_cmov_cond(m) {
            if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register {
                let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                ir_list.push(VmIr::Cmovcc(cond, d, s, d64));
                continue;
            }
            return Err(unsup(instr));
        }

        if let Some(cond) = map_setcc_cond(m) {
            if instr.op0_kind() == OpKind::Register {
                let (d, bits) = map_sub_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                if bits == 8 {
                    ir_list.push(VmIr::Setcc(cond, d));
                    continue;
                }
            }
            return Err(unsup(instr));
        }

        match m {
            Mnemonic::Nop | Mnemonic::Endbr64 => ir_list.push(VmIr::Nop),

            Mnemonic::Cdqe => ir_list.push(VmIr::MovsxReg(0, 0, 32, true)),

            Mnemonic::Mov => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::MovRegReg64(d, s)
                    } else {
                        VmIr::MovRegReg32(d, s)
                    });
                }
                (
                    OpKind::Register,
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64,
                ) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        let imm = if instr.op1_kind() == OpKind::Immediate64 {
                            instr.immediate64()
                        } else {
                            instr.immediate32to64() as u64
                        };
                        ir_list.push(VmIr::MovRegImm64(d, imm));
                    } else {
                        ir_list.push(VmIr::MovRegImm32(d, instr.immediate32()));
                    }
                }
                (OpKind::Register, OpKind::Memory) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (base, index, scale, disp) =
                        map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::MemOp {
                        kind: if d64 { MEM_LOAD64 } else { MEM_LOAD32 },
                        reg: d,
                        base,
                        index,
                        scale,
                        disp,
                        imm32: None,
                    });
                }
                (OpKind::Memory, OpKind::Register) => {
                    let (base, index, scale, disp) =
                        map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                    if let Some((s, s64)) = map_gpr(instr.op1_register()) {
                        ir_list.push(VmIr::MemOp {
                            kind: if s64 { MEM_STORE64 } else { MEM_STORE32 },
                            reg: s,
                            base,
                            index,
                            scale,
                            disp,
                            imm32: None,
                        });
                    } else if let Some((s, bits)) = map_sub_gpr(instr.op1_register()) {
                        ir_list.push(VmIr::MemOp {
                            kind: if bits == 8 { MEM_STORE8 } else { MEM_STORE16 },
                            reg: s,
                            base,
                            index,
                            scale,
                            disp,
                            imm32: None,
                        });
                    } else {
                        return Err(unsup(instr));
                    }
                }
                (OpKind::Memory, OpKind::Immediate32) => {
                    let (base, index, scale, disp) =
                        map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::MemOp {
                        kind: MEM_STORE_IMM32,
                        reg: 0,
                        base,
                        index,
                        scale,
                        disp,
                        imm32: Some(instr.immediate32()),
                    });
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Movzx => {
                let (d, _) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                match instr.op1_kind() {
                    OpKind::Register => {
                        let (s, bits) =
                            map_sub_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                        ir_list.push(VmIr::MovzxReg(d, s, bits));
                    }
                    OpKind::Memory => {
                        let (base, index, scale, disp) =
                            map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                        let kind = match instr.memory_size().size() {
                            1 => MEM_LOAD8_ZX,
                            2 => MEM_LOAD16_ZX,
                            _ => return Err(unsup(instr)),
                        };
                        ir_list.push(VmIr::MemOp {
                            kind,
                            reg: d,
                            base,
                            index,
                            scale,
                            disp,
                            imm32: None,
                        });
                    }
                    _ => return Err(unsup(instr)),
                }
            }

            Mnemonic::Movsx | Mnemonic::Movsxd => {
                let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                match instr.op1_kind() {
                    OpKind::Register => {
                        if m == Mnemonic::Movsxd {
                            let (s, _) =
                                map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                            ir_list.push(VmIr::MovsxReg(d, s, 32, d64));
                        } else {
                            let (s, bits) =
                                map_sub_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                            ir_list.push(VmIr::MovsxReg(d, s, bits, d64));
                        }
                    }
                    OpKind::Memory => {
                        let (base, index, scale, disp) =
                            map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                        let kind = match instr.memory_size().size() {
                            1 => MEM_LOAD8_SX,
                            2 => MEM_LOAD16_SX,
                            4 => MEM_LOAD32_SX64,
                            _ => return Err(unsup(instr)),
                        };
                        ir_list.push(VmIr::MemOp {
                            kind,
                            reg: d,
                            base,
                            index,
                            scale,
                            disp,
                            imm32: None,
                        });
                    }
                    _ => return Err(unsup(instr)),
                }
            }

            Mnemonic::Lea => {
                if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Memory {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (base, index, scale, disp) =
                        map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::MemOp {
                        kind: if d64 { MEM_LEA64 } else { MEM_LEA32 },
                        reg: d,
                        base,
                        index,
                        scale,
                        disp,
                        imm32: None,
                    });
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Inc => {
                if instr.op0_kind() == OpKind::Register {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::AddRegImm64(d, 1)
                    } else {
                        VmIr::AddRegImm32(d, 1)
                    });
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Dec => {
                if instr.op0_kind() == OpKind::Register {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::SubRegImm64(d, 1)
                    } else {
                        VmIr::SubRegImm32(d, 1)
                    });
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Neg => {
                if instr.op0_kind() == OpKind::Register {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::NegReg(d, d64));
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Not => {
                if instr.op0_kind() == OpKind::Register {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::NotReg(d, d64));
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Push => match instr.op0_kind() {
                OpKind::Register => {
                    let (r, r64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if !r64 {
                        return Err(unsup(instr));
                    }
                    ir_list.push(VmIr::PushReg(r));
                }
                OpKind::Immediate8to64 => ir_list.push(VmIr::PushImm32(instr.immediate8to64() as i32)),
                OpKind::Immediate32to64 => ir_list.push(VmIr::PushImm32(instr.immediate32to64() as i32)),
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Pop => {
                if instr.op0_kind() == OpKind::Register {
                    let (r, r64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if !r64 {
                        return Err(unsup(instr));
                    }
                    ir_list.push(VmIr::PopReg(r));
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Add => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::AddRegReg64(d, s)
                    } else {
                        VmIr::AddRegReg32(d, s)
                    });
                }
                (
                    OpKind::Register,
                    OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64,
                ) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to64 {
                            instr.immediate8to64() as u64
                        } else {
                            instr.immediate32to64() as u64
                        };
                        ir_list.push(VmIr::AddRegImm64(d, imm));
                    } else {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to32 {
                            instr.immediate8to32() as u32
                        } else {
                            instr.immediate32()
                        };
                        ir_list.push(VmIr::AddRegImm32(d, imm));
                    }
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Sub => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::SubRegReg64(d, s)
                    } else {
                        VmIr::SubRegReg32(d, s)
                    });
                }
                (
                    OpKind::Register,
                    OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64,
                ) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to64 {
                            instr.immediate8to64() as u64
                        } else {
                            instr.immediate32to64() as u64
                        };
                        ir_list.push(VmIr::SubRegImm64(d, imm));
                    } else {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to32 {
                            instr.immediate8to32() as u32
                        } else {
                            instr.immediate32()
                        };
                        ir_list.push(VmIr::SubRegImm32(d, imm));
                    }
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Imul => match instr.op_count() {
                2 if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::ImulRegReg64(d, s)
                    } else {
                        VmIr::ImulRegReg32(d, s)
                    });
                }
                3 if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        return Err(unsup(instr));
                    }
                    let imm = match instr.op2_kind() {
                        OpKind::Immediate8to32 => instr.immediate8to32(),
                        OpKind::Immediate32 => instr.immediate32() as i32,
                        _ => return Err(unsup(instr)),
                    };
                    ir_list.push(VmIr::ImulRegImm32(d, s, imm));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Xor => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::XorRegReg64(d, s)
                    } else {
                        VmIr::XorRegReg32(d, s)
                    });
                }
                (
                    OpKind::Register,
                    OpKind::Immediate8to32
                    | OpKind::Immediate32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64,
                ) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to64 {
                            instr.immediate8to64() as u64
                        } else {
                            instr.immediate32to64() as u64
                        };
                        ir_list.push(VmIr::XorRegImm64(d, imm));
                    } else {
                        let imm = if instr.op1_kind() == OpKind::Immediate8to32 {
                            instr.immediate8to32() as u32
                        } else {
                            instr.immediate32()
                        };
                        ir_list.push(VmIr::XorRegImm32(d, imm));
                    }
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::And => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::AndRegReg64(d, s)
                    } else {
                        VmIr::AndRegReg32(d, s)
                    });
                }
                (OpKind::Register, OpKind::Immediate8to32 | OpKind::Immediate32) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        return Err(unsup(instr));
                    }
                    let imm = if instr.op1_kind() == OpKind::Immediate8to32 {
                        instr.immediate8to32() as u32
                    } else {
                        instr.immediate32()
                    };
                    ir_list.push(VmIr::AndRegImm32(d, imm));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Or => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(if d64 {
                        VmIr::OrRegReg64(d, s)
                    } else {
                        VmIr::OrRegReg32(d, s)
                    });
                }
                (OpKind::Register, OpKind::Immediate8to32 | OpKind::Immediate32) => {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if d64 {
                        return Err(unsup(instr));
                    }
                    let imm = if instr.op1_kind() == OpKind::Immediate8to32 {
                        instr.immediate8to32() as u32
                    } else {
                        instr.immediate32()
                    };
                    ir_list.push(VmIr::OrRegImm32(d, imm));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Shl | Mnemonic::Sal => lift_shift(instr, SHIFT_SHL, &mut ir_list)?,
            Mnemonic::Shr => lift_shift(instr, SHIFT_SHR, &mut ir_list)?,
            Mnemonic::Sar => lift_shift(instr, SHIFT_SAR, &mut ir_list)?,
            Mnemonic::Rol => lift_shift(instr, SHIFT_ROL, &mut ir_list)?,
            Mnemonic::Ror => lift_shift(instr, SHIFT_ROR, &mut ir_list)?,

            Mnemonic::Test => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (r, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::TestRegReg(l, r, l64));
                }
                (OpKind::Register, OpKind::Immediate8) => {
                    let (l, bits) = map_sub_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    if bits != 8 {
                        return Err(unsup(instr));
                    }
                    ir_list.push(VmIr::TestRegImm(l, 2, instr.immediate8() as u32));
                }
                (OpKind::Register, OpKind::Immediate32 | OpKind::Immediate32to64) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let imm = if instr.op1_kind() == OpKind::Immediate32 {
                        instr.immediate32()
                    } else {
                        instr.immediate32to64() as u32
                    };
                    ir_list.push(VmIr::TestRegImm(l, l64 as u8, imm));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Cmp => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (r, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::CmpRegReg(l, r, l64));
                }
                (
                    OpKind::Register,
                    OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64,
                ) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let imm = match instr.op1_kind() {
                        OpKind::Immediate8to32 => instr.immediate8to32(),
                        OpKind::Immediate8to64 => instr.immediate8to64() as i32,
                        OpKind::Immediate32 => instr.immediate32() as i32,
                        OpKind::Immediate32to64 => instr.immediate32to64() as i32,
                        _ => unreachable!(),
                    };
                    ir_list.push(VmIr::CmpRegImm(l, l64, imm));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Jmp => {
                let target = instr.near_branch64();
                pending_branches.push((cur_ir_idx, instr.ip(), target));
                ir_list.push(VmIr::Jmp(0));
            }

            _ => return Err(unsup(instr)),
        }
    }

    let exit_idx = ir_list.len();
    rva_to_ir_idx.insert(end_rva, exit_idx);
    ir_list.push(VmIr::Exit);

    for (ir_idx, src_rva, target_rva) in pending_branches {
        let Some(&target_ir_idx) = rva_to_ir_idx.get(&target_rva) else {
            return Err(LiftError::OutOfRegionBranch {
                rva: src_rva,
                target: target_rva,
            });
        };
        match &mut ir_list[ir_idx] {
            VmIr::Jmp(t) => *t = target_ir_idx,
            VmIr::Jcc(_, t) => *t = target_ir_idx,
            _ => unreachable!(),
        }
    }

    Ok(ir_list)
}

fn lift_shift(instr: &Instruction, sub: u8, ir_list: &mut Vec<VmIr>) -> Result<(), LiftError> {
    if instr.op0_kind() != OpKind::Register {
        return Err(unsup(instr));
    }
    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
    match instr.op1_kind() {
        OpKind::Immediate8 => {
            let cnt = instr.immediate8();
            ir_list.push(match sub {
                SHIFT_SHL => VmIr::ShlRegImm(d, d64, cnt),
                SHIFT_SHR => VmIr::ShrRegImm(d, d64, cnt),
                SHIFT_SAR => VmIr::SarRegImm(d, d64, cnt),
                SHIFT_ROL => VmIr::RolRegImm(d, d64, cnt),
                SHIFT_ROR => VmIr::RorRegImm(d, d64, cnt),
                _ => return Err(unsup(instr)),
            });
            Ok(())
        }
        OpKind::Register if instr.op1_register() == Register::CL => {
            ir_list.push(VmIr::ShiftRegCl(sub, d, d64));
            Ok(())
        }
        _ => Err(unsup(instr)),
    }
}

fn unsup(instr: &Instruction) -> LiftError {
    LiftError::UnsupportedInstruction {
        rva: instr.ip(),
        detail: format!("{:?}", instr),
    }
}
