//! Lifts x86-64 machine code (decoded via `iced-x86`) into `aegis-common` VM IR.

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
    AndRegReg64(u8, u8),
    AndRegReg32(u8, u8),
    AndRegImm32(u8, u32),
    OrRegReg64(u8, u8),
    OrRegReg32(u8, u8),
    ShlRegImm(u8, bool, u8),
    ShrRegImm(u8, bool, u8),
    CmpRegReg(u8, u8, bool),
    TestRegReg(u8, u8, bool),
    CmpRegImm(u8, bool, i32),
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

/// Maps an `iced-x86` GPR (64-bit or 32-bit) to `(reg_index 0..15, is_64bit)`.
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
    let mut pending_branches: Vec<(usize, u64, u64)> = Vec::new(); // (ir_idx, src_rva, target_rva)

    for instr in &instructions {
        let cur_ir_idx = ir_list.len();
        rva_to_ir_idx.insert(instr.ip(), cur_ir_idx);

        match instr.mnemonic() {
            Mnemonic::Nop => ir_list.push(VmIr::Nop),

            Mnemonic::Mov => {
                match (instr.op0_kind(), instr.op1_kind()) {
                    (OpKind::Register, OpKind::Register) => {
                        let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                        let (s, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                        ir_list.push(if d64 {
                            VmIr::MovRegReg64(d, s)
                        } else {
                            VmIr::MovRegReg32(d, s)
                        });
                    }
                    (OpKind::Register, OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64) => {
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
                        let (s, s64) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                        let (base, index, scale, disp) =
                            map_mem_operands(instr).ok_or_else(|| unsup(instr))?;
                        ir_list.push(VmIr::MemOp {
                            kind: if s64 { MEM_STORE64 } else { MEM_STORE32 },
                            reg: s,
                            base,
                            index,
                            scale,
                            disp,
                            imm32: None,
                        });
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
                (OpKind::Register, OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64) => {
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
                (OpKind::Register, OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64) => {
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
                    ir_list.push(VmIr::XorRegImm32(d, imm));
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
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Shl | Mnemonic::Sal => {
                if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Immediate8 {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::ShlRegImm(d, d64, instr.immediate8()));
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Shr => {
                if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Immediate8 {
                    let (d, d64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::ShrRegImm(d, d64, instr.immediate8()));
                } else {
                    return Err(unsup(instr));
                }
            }

            Mnemonic::Test => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (r, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::TestRegReg(l, r, l64));
                }
                _ => return Err(unsup(instr)),
            },

            Mnemonic::Cmp => match (instr.op0_kind(), instr.op1_kind()) {
                (OpKind::Register, OpKind::Register) => {
                    let (l, l64) = map_gpr(instr.op0_register()).ok_or_else(|| unsup(instr))?;
                    let (r, _) = map_gpr(instr.op1_register()).ok_or_else(|| unsup(instr))?;
                    ir_list.push(VmIr::CmpRegReg(l, r, l64));
                }
                (OpKind::Register, OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32 | OpKind::Immediate32to64) => {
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

            Mnemonic::Je | Mnemonic::Jne | Mnemonic::Jl | Mnemonic::Jge | Mnemonic::Jle | Mnemonic::Jg | Mnemonic::Jb | Mnemonic::Jae => {
                let cond = match instr.mnemonic() {
                    Mnemonic::Je => COND_E,
                    Mnemonic::Jne => COND_NE,
                    Mnemonic::Jl => COND_L,
                    Mnemonic::Jge => COND_GE,
                    Mnemonic::Jle => COND_LE,
                    Mnemonic::Jg => COND_G,
                    Mnemonic::Jb => COND_B,
                    Mnemonic::Jae => COND_AE,
                    _ => unreachable!(),
                };
                let target = instr.near_branch64();
                pending_branches.push((cur_ir_idx, instr.ip(), target));
                ir_list.push(VmIr::Jcc(cond, 0));
            }

            _ => return Err(unsup(instr)),
        }
    }

    let exit_idx = ir_list.len();
    rva_to_ir_idx.insert(end_rva, exit_idx);
    ir_list.push(VmIr::Exit);

    // Resolve branch targets to IR indices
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

fn unsup(instr: &Instruction) -> LiftError {
    LiftError::UnsupportedInstruction {
        rva: instr.ip(),
        detail: format!("{:?}", instr),
    }
}
