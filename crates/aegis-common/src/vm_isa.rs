//! Extended L3 Custom Virtual Machine ISA (48 opcodes) & `#![no_std]` Interpreter for x86-64.
//!
//! Register indices 0..15 map 1-to-1 to x86-64 hardware register numbers:
//! 0:RAX, 1:RCX, 2:RDX, 3:RBX, 4:RSP, 5:RBP, 6:RSI, 7:RDI, 8..15:R8..R15.

/// Runtime CPU context saved/restored around VM execution.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VmContext {
    pub regs: [u64; 16],
    pub rflags: u64,
    pub resume_rip: u64,
}

/// Canonical VM opcodes (0..48). Each compiled VM block permutes these via `opcode_decode_map`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmOpcode {
    Nop = 0,
    Exit = 1,
    MovRegImm64 = 2,
    MovRegImm32 = 3,
    MovRegReg64 = 4,
    MovRegReg32 = 5,
    AddRegReg64 = 6,
    AddRegReg32 = 7,
    AddRegImm64 = 8,
    AddRegImm32 = 9,
    SubRegReg64 = 10,
    SubRegReg32 = 11,
    SubRegImm64 = 12,
    SubRegImm32 = 13,
    ImulRegReg64 = 14,
    ImulRegReg32 = 15,
    ImulRegImm32 = 16,
    XorRegReg64 = 17,
    XorRegReg32 = 18,
    XorRegImm32 = 19,
    AndRegReg64 = 20,
    AndRegReg32 = 21,
    AndRegImm32 = 22,
    OrRegReg64 = 23,
    OrRegReg32 = 24,
    ShlRegImm = 25,
    ShrRegImm = 26,
    CmpRegReg = 27,
    CmpRegImm = 28,
    Jmp = 29,
    Jcc = 30,
    MemOp = 31,
    // Extended x86-64 ISA (32..47)
    XorRegImm64 = 32,
    OrRegImm32 = 33,
    SarRegImm = 34,
    RolRegImm = 35,
    RorRegImm = 36,
    ShiftRegCl = 37,
    NegReg = 38,
    NotReg = 39,
    MovzxReg = 40,
    MovsxReg = 41,
    Cmovcc = 42,
    TestRegImm = 43,
    PushReg = 44,
    PopReg = 45,
    PushImm32 = 46,
    Setcc = 47,
}

pub const VM_OPCODE_COUNT: usize = 48;

// Condition codes (for Jcc, Cmovcc, Setcc)
pub const COND_E: u8 = 0;
pub const COND_NE: u8 = 1;
pub const COND_L: u8 = 2;
pub const COND_GE: u8 = 3;
pub const COND_LE: u8 = 4;
pub const COND_G: u8 = 5;
pub const COND_B: u8 = 6;
pub const COND_AE: u8 = 7;
pub const COND_BE: u8 = 8;
pub const COND_A: u8 = 9;
pub const COND_S: u8 = 10;
pub const COND_NS: u8 = 11;

// ShiftRegCl sub-ops
pub const SHIFT_SHL: u8 = 0;
pub const SHIFT_SHR: u8 = 1;
pub const SHIFT_SAR: u8 = 2;
pub const SHIFT_ROL: u8 = 3;
pub const SHIFT_ROR: u8 = 4;

// MemOp kinds
pub const MEM_LOAD64: u8 = 0;
pub const MEM_LOAD32: u8 = 1;
pub const MEM_STORE64: u8 = 2;
pub const MEM_STORE32: u8 = 3;
pub const MEM_LEA64: u8 = 4;
pub const MEM_LEA32: u8 = 5;
pub const MEM_STORE_IMM32: u8 = 6;
pub const MEM_LOAD8_ZX: u8 = 7;
pub const MEM_LOAD16_ZX: u8 = 8;
pub const MEM_LOAD8_SX: u8 = 9;
pub const MEM_LOAD16_SX: u8 = 10;
pub const MEM_LOAD32_SX64: u8 = 11;
pub const MEM_STORE8: u8 = 12;
pub const MEM_STORE16: u8 = 13;

const FLAG_CF: u64 = 1 << 0;
const FLAG_ZF: u64 = 1 << 6;
const FLAG_SF: u64 = 1 << 7;
const FLAG_OF: u64 = 1 << 11;
const ARITH_FLAGS_MASK: u64 = FLAG_CF | FLAG_ZF | FLAG_SF | FLAG_OF;

#[inline(always)]
fn set_sub_flags_64(rflags: &mut u64, lhs: u64, rhs: u64) {
    let (res, cf) = lhs.overflowing_sub(rhs);
    let (_, of) = (lhs as i64).overflowing_sub(rhs as i64);
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if cf {
        f |= FLAG_CF;
    }
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i64) < 0 {
        f |= FLAG_SF;
    }
    if of {
        f |= FLAG_OF;
    }
    *rflags = f;
}

#[inline(always)]
fn set_sub_flags_32(rflags: &mut u64, lhs: u32, rhs: u32) {
    let (res, cf) = lhs.overflowing_sub(rhs);
    let (_, of) = (lhs as i32).overflowing_sub(rhs as i32);
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if cf {
        f |= FLAG_CF;
    }
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i32) < 0 {
        f |= FLAG_SF;
    }
    if of {
        f |= FLAG_OF;
    }
    *rflags = f;
}

#[inline(always)]
fn set_add_flags_64(rflags: &mut u64, lhs: u64, rhs: u64) {
    let (res, cf) = lhs.overflowing_add(rhs);
    let (_, of) = (lhs as i64).overflowing_add(rhs as i64);
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if cf {
        f |= FLAG_CF;
    }
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i64) < 0 {
        f |= FLAG_SF;
    }
    if of {
        f |= FLAG_OF;
    }
    *rflags = f;
}

#[inline(always)]
fn set_add_flags_32(rflags: &mut u64, lhs: u32, rhs: u32) {
    let (res, cf) = lhs.overflowing_add(rhs);
    let (_, of) = (lhs as i32).overflowing_add(rhs as i32);
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if cf {
        f |= FLAG_CF;
    }
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i32) < 0 {
        f |= FLAG_SF;
    }
    if of {
        f |= FLAG_OF;
    }
    *rflags = f;
}

#[inline(always)]
fn set_logic_flags_64(rflags: &mut u64, res: u64) {
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i64) < 0 {
        f |= FLAG_SF;
    }
    *rflags = f;
}

#[inline(always)]
fn set_logic_flags_32(rflags: &mut u64, res: u32) {
    let mut f = *rflags & !ARITH_FLAGS_MASK;
    if res == 0 {
        f |= FLAG_ZF;
    }
    if (res as i32) < 0 {
        f |= FLAG_SF;
    }
    *rflags = f;
}

#[inline(always)]
fn eval_cond(rflags: u64, cond: u8) -> bool {
    let zf = (rflags & FLAG_ZF) != 0;
    let sf = (rflags & FLAG_SF) != 0;
    let of = (rflags & FLAG_OF) != 0;
    let cf = (rflags & FLAG_CF) != 0;
    match cond {
        COND_E => zf,
        COND_NE => !zf,
        COND_L => sf != of,
        COND_GE => sf == of,
        COND_LE => zf || (sf != of),
        COND_G => !zf && (sf == of),
        COND_B => cf,
        COND_AE => !cf,
        COND_BE => cf || zf,
        COND_A => !cf && !zf,
        COND_S => sf,
        COND_NS => !sf,
        _ => false,
    }
}

pub const IDENTITY_REG_MAP: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// Fast position-dependent SplitMix-style rolling byte mask for dynamic bytecode decoding.
/// Returns `0` when `seed == 0` (unmasked legacy mode).
#[inline(always)]
pub const fn rolling_mask(seed: u64, pc: usize) -> u8 {
    if seed == 0 {
        return 0;
    }
    let mut z = seed.wrapping_add((pc as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) & 0xFF) as u8
}

/// Applies the position-dependent rolling keystream in-place (symmetric mask/unmask).
pub fn apply_rolling_mask(seed: u64, data: &mut [u8]) {
    if seed == 0 {
        return;
    }
    let mut i = 0usize;
    while i < data.len() {
        data[i] ^= rolling_mask(seed, i);
        i += 1;
    }
}

#[inline(always)]
fn read_u8(code: &[u8], pc: &mut usize, seed: u64) -> Option<u8> {
    let idx = *pc;
    if idx >= code.len() {
        return None;
    }
    let v = code[idx] ^ rolling_mask(seed, idx);
    *pc = idx + 1;
    Some(v)
}

#[inline(always)]
fn read_reg(code: &[u8], pc: &mut usize, seed: u64, reg_map: &[u8; 16]) -> Option<usize> {
    let wire = (read_u8(code, pc, seed)? & 0x0F) as usize;
    Some((reg_map[wire] & 0x0F) as usize)
}

#[inline(always)]
fn read_u16(code: &[u8], pc: &mut usize, seed: u64) -> Option<u16> {
    let b0 = read_u8(code, pc, seed)?;
    let b1 = read_u8(code, pc, seed)?;
    Some(u16::from_le_bytes([b0, b1]))
}

#[inline(always)]
fn read_u32(code: &[u8], pc: &mut usize, seed: u64) -> Option<u32> {
    let b0 = read_u8(code, pc, seed)?;
    let b1 = read_u8(code, pc, seed)?;
    let b2 = read_u8(code, pc, seed)?;
    let b3 = read_u8(code, pc, seed)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

#[inline(always)]
fn read_u64(code: &[u8], pc: &mut usize, seed: u64) -> Option<u64> {
    let b0 = read_u8(code, pc, seed)?;
    let b1 = read_u8(code, pc, seed)?;
    let b2 = read_u8(code, pc, seed)?;
    let b3 = read_u8(code, pc, seed)?;
    let b4 = read_u8(code, pc, seed)?;
    let b5 = read_u8(code, pc, seed)?;
    let b6 = read_u8(code, pc, seed)?;
    let b7 = read_u8(code, pc, seed)?;
    Some(u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
}

/// Legacy wrapper executing VM bytecode with identity register map and no rolling mask.
///
/// # Safety
/// Same requirements as [`execute_vm_hardened`].
pub unsafe fn execute_vm(
    ctx: &mut VmContext,
    bytecode: &[u8],
    opcode_decode_map: &[u8; VM_OPCODE_COUNT],
) -> bool {
    execute_vm_hardened(ctx, bytecode, opcode_decode_map, &IDENTITY_REG_MAP, 0)
}

/// Executes VM bytecode with randomized opcode map, randomized virtual register bijection
/// (`reg_decode_map`), and on-the-fly position-dependent rolling byte decryption (`rolling_seed`).
///
/// # Safety
/// `MemOp`, `PushReg`, `PopReg`, and `PushImm32` dereference addresses computed from `ctx.regs`.
pub unsafe fn execute_vm_hardened(
    ctx: &mut VmContext,
    bytecode: &[u8],
    opcode_decode_map: &[u8; VM_OPCODE_COUNT],
    reg_decode_map: &[u8; 16],
    rolling_seed: u64,
) -> bool {
    execute_vm_inner(ctx, bytecode, opcode_decode_map, reg_decode_map, rolling_seed).is_some()
}

unsafe fn execute_vm_inner(
    ctx: &mut VmContext,
    bytecode: &[u8],
    opcode_decode_map: &[u8; VM_OPCODE_COUNT],
    reg_map: &[u8; 16],
    seed: u64,
) -> Option<()> {
    let mut pc = 0usize;

    while pc < bytecode.len() {
        let wire_op = read_u8(bytecode, &mut pc, seed)? as usize;
        if wire_op >= VM_OPCODE_COUNT {
            return None;
        }
        let op = opcode_decode_map[wire_op];

        match op {
            0 => {}              // Nop
            1 => return Some(()), // Exit
            2 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u64(bytecode, &mut pc, seed)?;
                ctx.regs[dst] = imm;
            }
            3 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                ctx.regs[dst] = imm as u64;
            }
            4 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                ctx.regs[dst] = ctx.regs[src];
            }
            5 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                ctx.regs[dst] = (ctx.regs[src] as u32) as u64;
            }
            6 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let (lhs, rhs) = (ctx.regs[dst], ctx.regs[src]);
                set_add_flags_64(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_add(rhs);
            }
            7 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let (lhs, rhs) = (ctx.regs[dst] as u32, ctx.regs[src] as u32);
                set_add_flags_32(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_add(rhs) as u64;
            }
            8 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u64(bytecode, &mut pc, seed)?;
                let lhs = ctx.regs[dst];
                set_add_flags_64(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_add(imm);
            }
            9 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                let lhs = ctx.regs[dst] as u32;
                set_add_flags_32(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_add(imm) as u64;
            }
            10 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let (lhs, rhs) = (ctx.regs[dst], ctx.regs[src]);
                set_sub_flags_64(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_sub(rhs);
            }
            11 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let (lhs, rhs) = (ctx.regs[dst] as u32, ctx.regs[src] as u32);
                set_sub_flags_32(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_sub(rhs) as u64;
            }
            12 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u64(bytecode, &mut pc, seed)?;
                let lhs = ctx.regs[dst];
                set_sub_flags_64(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_sub(imm);
            }
            13 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                let lhs = ctx.regs[dst] as u32;
                set_sub_flags_32(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_sub(imm) as u64;
            }
            14 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                ctx.regs[dst] = (ctx.regs[dst] as i64).wrapping_mul(ctx.regs[src] as i64) as u64;
            }
            15 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                ctx.regs[dst] =
                    ((ctx.regs[dst] as i32).wrapping_mul(ctx.regs[src] as i32) as u32) as u64;
            }
            16 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)? as i32;
                ctx.regs[dst] = ((ctx.regs[src] as i32).wrapping_mul(imm) as u32) as u64;
            }
            17 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = ctx.regs[dst] ^ ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            18 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = (ctx.regs[dst] as u32) ^ (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            19 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                let res = (ctx.regs[dst] as u32) ^ imm;
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            20 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = ctx.regs[dst] & ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            21 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = (ctx.regs[dst] as u32) & (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            22 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                let res = (ctx.regs[dst] as u32) & imm;
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            23 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = ctx.regs[dst] | ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            24 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let res = (ctx.regs[dst] as u32) | (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            25 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cnt = read_u8(bytecode, &mut pc, seed)?;
                if is_64 {
                    let res = ctx.regs[dst].wrapping_shl((cnt & 63) as u32);
                    set_logic_flags_64(&mut ctx.rflags, res);
                    ctx.regs[dst] = res;
                } else {
                    let res = (ctx.regs[dst] as u32).wrapping_shl((cnt & 31) as u32);
                    set_logic_flags_32(&mut ctx.rflags, res);
                    ctx.regs[dst] = res as u64;
                }
            }
            26 => {
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cnt = read_u8(bytecode, &mut pc, seed)?;
                if is_64 {
                    let res = ctx.regs[dst].wrapping_shr((cnt & 63) as u32);
                    set_logic_flags_64(&mut ctx.rflags, res);
                    ctx.regs[dst] = res;
                } else {
                    let res = (ctx.regs[dst] as u32).wrapping_shr((cnt & 31) as u32);
                    set_logic_flags_32(&mut ctx.rflags, res);
                    ctx.regs[dst] = res as u64;
                }
            }
            27 => {
                // CmpRegReg / TestRegReg (mode bit0 = is_64, bit1 = is_test)
                let lhs = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let rhs = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let mode = read_u8(bytecode, &mut pc, seed)?;
                let is_64 = (mode & 1) != 0;
                let is_test = (mode & 2) != 0;
                if is_test {
                    if is_64 {
                        set_logic_flags_64(&mut ctx.rflags, ctx.regs[lhs] & ctx.regs[rhs]);
                    } else {
                        set_logic_flags_32(
                            &mut ctx.rflags,
                            (ctx.regs[lhs] as u32) & (ctx.regs[rhs] as u32),
                        );
                    }
                } else if is_64 {
                    set_sub_flags_64(&mut ctx.rflags, ctx.regs[lhs], ctx.regs[rhs]);
                } else {
                    set_sub_flags_32(&mut ctx.rflags, ctx.regs[lhs] as u32, ctx.regs[rhs] as u32);
                }
            }
            28 => {
                let lhs = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let imm = read_u32(bytecode, &mut pc, seed)? as i32;
                if is_64 {
                    set_sub_flags_64(&mut ctx.rflags, ctx.regs[lhs], (imm as i64) as u64);
                } else {
                    set_sub_flags_32(&mut ctx.rflags, ctx.regs[lhs] as u32, imm as u32);
                }
            }
            29 => {
                let target = read_u16(bytecode, &mut pc, seed)? as usize;
                pc = target;
            }
            30 => {
                let cond = read_u8(bytecode, &mut pc, seed)?;
                let target = read_u16(bytecode, &mut pc, seed)? as usize;
                if eval_cond(ctx.rflags, cond) {
                    pc = target;
                }
            }
            31 => {
                let kind = read_u8(bytecode, &mut pc, seed)?;
                let reg = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let base_wire = read_u8(bytecode, &mut pc, seed)?;
                let index_wire = read_u8(bytecode, &mut pc, seed)?;
                let scale = read_u8(bytecode, &mut pc, seed)?;
                let disp = read_u32(bytecode, &mut pc, seed)? as i32;

                let mut addr = 0u64;
                if base_wire < 16 {
                    let base = (reg_map[base_wire as usize] & 0x0F) as usize;
                    addr = addr.wrapping_add(ctx.regs[base]);
                }
                if index_wire < 16 {
                    let index = (reg_map[index_wire as usize] & 0x0F) as usize;
                    addr = addr.wrapping_add(ctx.regs[index].wrapping_mul(scale as u64));
                }
                addr = addr.wrapping_add((disp as i64) as u64);

                match kind {
                    MEM_LOAD64 => {
                        ctx.regs[reg] = core::ptr::read_unaligned(addr as *const u64);
                    }
                    MEM_LOAD32 => {
                        ctx.regs[reg] = core::ptr::read_unaligned(addr as *const u32) as u64;
                    }
                    MEM_STORE64 => {
                        core::ptr::write_unaligned(addr as *mut u64, ctx.regs[reg]);
                    }
                    MEM_STORE32 => {
                        core::ptr::write_unaligned(addr as *mut u32, ctx.regs[reg] as u32);
                    }
                    MEM_LEA64 => {
                        ctx.regs[reg] = addr;
                    }
                    MEM_LEA32 => {
                        ctx.regs[reg] = (addr as u32) as u64;
                    }
                    MEM_STORE_IMM32 => {
                        let imm = read_u32(bytecode, &mut pc, seed)?;
                        core::ptr::write_unaligned(addr as *mut u32, imm);
                    }
                    MEM_LOAD8_ZX => {
                        ctx.regs[reg] = core::ptr::read_unaligned(addr as *const u8) as u64;
                    }
                    MEM_LOAD16_ZX => {
                        ctx.regs[reg] = core::ptr::read_unaligned(addr as *const u16) as u64;
                    }
                    MEM_LOAD8_SX => {
                        ctx.regs[reg] =
                            ((core::ptr::read_unaligned(addr as *const u8) as i8) as i64) as u64;
                    }
                    MEM_LOAD16_SX => {
                        ctx.regs[reg] =
                            ((core::ptr::read_unaligned(addr as *const u16) as i16) as i64) as u64;
                    }
                    MEM_LOAD32_SX64 => {
                        ctx.regs[reg] =
                            ((core::ptr::read_unaligned(addr as *const u32) as i32) as i64) as u64;
                    }
                    MEM_STORE8 => {
                        core::ptr::write_unaligned(addr as *mut u8, ctx.regs[reg] as u8);
                    }
                    MEM_STORE16 => {
                        core::ptr::write_unaligned(addr as *mut u16, ctx.regs[reg] as u16);
                    }
                    _ => return None,
                }
            }
            32 => {
                // XorRegImm64
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u64(bytecode, &mut pc, seed)?;
                let res = ctx.regs[dst] ^ imm;
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            33 => {
                // OrRegImm32
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                let res = (ctx.regs[dst] as u32) | imm;
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            34 => {
                // SarRegImm
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cnt = read_u8(bytecode, &mut pc, seed)?;
                if is_64 {
                    let res = ((ctx.regs[dst] as i64).wrapping_shr((cnt & 63) as u32)) as u64;
                    set_logic_flags_64(&mut ctx.rflags, res);
                    ctx.regs[dst] = res;
                } else {
                    let res = ((ctx.regs[dst] as i32).wrapping_shr((cnt & 31) as u32)) as u32;
                    set_logic_flags_32(&mut ctx.rflags, res);
                    ctx.regs[dst] = res as u64;
                }
            }
            35 => {
                // RolRegImm
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cnt = read_u8(bytecode, &mut pc, seed)?;
                if is_64 {
                    ctx.regs[dst] = ctx.regs[dst].rotate_left((cnt & 63) as u32);
                } else {
                    ctx.regs[dst] = (ctx.regs[dst] as u32).rotate_left((cnt & 31) as u32) as u64;
                }
            }
            36 => {
                // RorRegImm
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cnt = read_u8(bytecode, &mut pc, seed)?;
                if is_64 {
                    ctx.regs[dst] = ctx.regs[dst].rotate_right((cnt & 63) as u32);
                } else {
                    ctx.regs[dst] = (ctx.regs[dst] as u32).rotate_right((cnt & 31) as u32) as u64;
                }
            }
            37 => {
                // ShiftRegCl (sub_op, dst, is_64) using hardware CL = regs[1] & 0xFF
                let sub = read_u8(bytecode, &mut pc, seed)?;
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let cl = (ctx.regs[1] & 0xFF) as u32;
                if is_64 {
                    let c = cl & 63;
                    let res = match sub {
                        SHIFT_SHL => ctx.regs[dst].wrapping_shl(c),
                        SHIFT_SHR => ctx.regs[dst].wrapping_shr(c),
                        SHIFT_SAR => ((ctx.regs[dst] as i64).wrapping_shr(c)) as u64,
                        SHIFT_ROL => ctx.regs[dst].rotate_left(c),
                        SHIFT_ROR => ctx.regs[dst].rotate_right(c),
                        _ => return None,
                    };
                    if sub <= SHIFT_SAR && c != 0 {
                        set_logic_flags_64(&mut ctx.rflags, res);
                    }
                    ctx.regs[dst] = res;
                } else {
                    let c = cl & 31;
                    let v = ctx.regs[dst] as u32;
                    let res = match sub {
                        SHIFT_SHL => v.wrapping_shl(c),
                        SHIFT_SHR => v.wrapping_shr(c),
                        SHIFT_SAR => ((v as i32).wrapping_shr(c)) as u32,
                        SHIFT_ROL => v.rotate_left(c),
                        SHIFT_ROR => v.rotate_right(c),
                        _ => return None,
                    };
                    if sub <= SHIFT_SAR && c != 0 {
                        set_logic_flags_32(&mut ctx.rflags, res);
                    }
                    ctx.regs[dst] = res as u64;
                }
            }
            38 => {
                // NegReg
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                if is_64 {
                    let v = ctx.regs[dst];
                    set_sub_flags_64(&mut ctx.rflags, 0, v);
                    ctx.regs[dst] = v.wrapping_neg();
                } else {
                    let v = ctx.regs[dst] as u32;
                    set_sub_flags_32(&mut ctx.rflags, 0, v);
                    ctx.regs[dst] = v.wrapping_neg() as u64;
                }
            }
            39 => {
                // NotReg
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                if is_64 {
                    ctx.regs[dst] = !ctx.regs[dst];
                } else {
                    ctx.regs[dst] = (!(ctx.regs[dst] as u32)) as u64;
                }
            }
            40 => {
                // MovzxReg (dst, src, src_bits: 8 or 16)
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let bits = read_u8(bytecode, &mut pc, seed)?;
                ctx.regs[dst] = match bits {
                    8 => (ctx.regs[src] as u8) as u64,
                    16 => (ctx.regs[src] as u16) as u64,
                    _ => return None,
                };
            }
            41 => {
                // MovsxReg (dst, src, src_bits: 8/16/32, dst_is_64)
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let bits = read_u8(bytecode, &mut pc, seed)?;
                let dst_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                let val_i64 = match bits {
                    8 => (ctx.regs[src] as i8) as i64,
                    16 => (ctx.regs[src] as i16) as i64,
                    32 => (ctx.regs[src] as i32) as i64,
                    _ => return None,
                };
                ctx.regs[dst] = if dst_64 {
                    val_i64 as u64
                } else {
                    (val_i64 as u32) as u64
                };
            }
            42 => {
                // Cmovcc (cond, dst, src, is_64)
                let cond = read_u8(bytecode, &mut pc, seed)?;
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let is_64 = read_u8(bytecode, &mut pc, seed)? != 0;
                if eval_cond(ctx.rflags, cond) {
                    ctx.regs[dst] = if is_64 {
                        ctx.regs[src]
                    } else {
                        (ctx.regs[src] as u32) as u64
                    };
                } else if !is_64 {
                    ctx.regs[dst] = (ctx.regs[dst] as u32) as u64;
                }
            }
            43 => {
                // TestRegImm (mode: 0 = 32-bit, 1 = 64-bit, 2 = 8-bit)
                let lhs = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let mode = read_u8(bytecode, &mut pc, seed)?;
                let imm = read_u32(bytecode, &mut pc, seed)?;
                match mode {
                    1 => set_logic_flags_64(
                        &mut ctx.rflags,
                        ctx.regs[lhs] & ((imm as i32) as i64 as u64),
                    ),
                    2 => {
                        let res = (ctx.regs[lhs] as u8) & (imm as u8);
                        let mut f = ctx.rflags & !ARITH_FLAGS_MASK;
                        if res == 0 {
                            f |= FLAG_ZF;
                        }
                        if (res as i8) < 0 {
                            f |= FLAG_SF;
                        }
                        ctx.rflags = f;
                    }
                    _ => set_logic_flags_32(&mut ctx.rflags, (ctx.regs[lhs] as u32) & imm),
                }
            }
            44 => {
                // PushReg (hardware RSP = regs[4])
                let src = read_reg(bytecode, &mut pc, seed, reg_map)?;
                ctx.regs[4] = ctx.regs[4].wrapping_sub(8);
                core::ptr::write_unaligned(ctx.regs[4] as *mut u64, ctx.regs[src]);
            }
            45 => {
                // PopReg
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let v = core::ptr::read_unaligned(ctx.regs[4] as *const u64);
                ctx.regs[4] = ctx.regs[4].wrapping_add(8);
                ctx.regs[dst] = v;
            }
            46 => {
                // PushImm32
                let imm = read_u32(bytecode, &mut pc, seed)? as i32;
                ctx.regs[4] = ctx.regs[4].wrapping_sub(8);
                core::ptr::write_unaligned(ctx.regs[4] as *mut u64, (imm as i64) as u64);
            }
            47 => {
                // Setcc (cond, dst_reg low byte)
                let cond = read_u8(bytecode, &mut pc, seed)?;
                let dst = read_reg(bytecode, &mut pc, seed, reg_map)?;
                let bit = if eval_cond(ctx.rflags, cond) { 1u64 } else { 0u64 };
                ctx.regs[dst] = (ctx.regs[dst] & !0xFF) | bit;
            }
            _ => return None,
        }
    }

    Some(())
}
