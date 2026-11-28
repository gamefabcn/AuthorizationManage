//! L3 Custom Virtual Machine ISA & `#![no_std]` Interpreter.
//!
//! Register indices 0..15 map 1-to-1 to x86-64 hardware register numbers:
//! 0:RAX, 1:RCX, 2:RDX, 3:RBX, 4:RSP, 5:RBP, 6:RSI, 7:RDI, 8..15:R8..R15.

/// Runtime CPU context saved by `_aegis_vm_entry` and mutated by the VM interpreter.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VmContext {
    pub regs: [u64; 16],
    pub rflags: u64,
    pub resume_rip: u64,
}

/// Canonical VM opcodes (0..32). On disk/wire, each VM block maps these through a
/// randomized permutation table (`opcode_decode_map`).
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
}

pub const VM_OPCODE_COUNT: usize = 32;

pub const COND_E: u8 = 0;
pub const COND_NE: u8 = 1;
pub const COND_L: u8 = 2;
pub const COND_GE: u8 = 3;
pub const COND_LE: u8 = 4;
pub const COND_G: u8 = 5;
pub const COND_B: u8 = 6;
pub const COND_AE: u8 = 7;

pub const MEM_LOAD64: u8 = 0;
pub const MEM_LOAD32: u8 = 1;
pub const MEM_STORE64: u8 = 2;
pub const MEM_STORE32: u8 = 3;
pub const MEM_LEA64: u8 = 4;
pub const MEM_LEA32: u8 = 5;
pub const MEM_STORE_IMM32: u8 = 6;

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
        _ => false,
    }
}

#[inline(always)]
fn read_u8(code: &[u8], pc: &mut usize) -> Option<u8> {
    if *pc >= code.len() {
        return None;
    }
    let v = code[*pc];
    *pc += 1;
    Some(v)
}

#[inline(always)]
fn read_u16(code: &[u8], pc: &mut usize) -> Option<u16> {
    if *pc + 2 > code.len() {
        return None;
    }
    let v = u16::from_le_bytes([code[*pc], code[*pc + 1]]);
    *pc += 2;
    Some(v)
}

#[inline(always)]
fn read_u32(code: &[u8], pc: &mut usize) -> Option<u32> {
    if *pc + 4 > code.len() {
        return None;
    }
    let v = u32::from_le_bytes([code[*pc], code[*pc + 1], code[*pc + 2], code[*pc + 3]]);
    *pc += 4;
    Some(v)
}

#[inline(always)]
fn read_u64(code: &[u8], pc: &mut usize) -> Option<u64> {
    if *pc + 8 > code.len() {
        return None;
    }
    let v = u64::from_le_bytes([
        code[*pc],
        code[*pc + 1],
        code[*pc + 2],
        code[*pc + 3],
        code[*pc + 4],
        code[*pc + 5],
        code[*pc + 6],
        code[*pc + 7],
    ]);
    *pc += 8;
    Some(v)
}

/// Executes decrypted VM bytecode against `ctx` using the per-block randomized `opcode_decode_map`.
///
/// # Safety
/// `MemOp` instructions dereference memory addresses computed from `ctx.regs` (e.g., stack frame
/// slots `[rbp - disp]` / `[rsp + disp]`). Callers must ensure `ctx` holds valid native stack/memory pointers.
pub unsafe fn execute_vm(ctx: &mut VmContext, bytecode: &[u8], opcode_decode_map: &[u8; 32]) -> bool {
    execute_vm_inner(ctx, bytecode, opcode_decode_map).is_some()
}

unsafe fn execute_vm_inner(
    ctx: &mut VmContext,
    bytecode: &[u8],
    opcode_decode_map: &[u8; 32],
) -> Option<()> {
    let mut pc = 0usize;

    while pc < bytecode.len() {
        let wire_op = read_u8(bytecode, &mut pc)? as usize;
        if wire_op >= VM_OPCODE_COUNT {
            return None;
        }
        let op = opcode_decode_map[wire_op];

        match op {
            0 => {} // Nop
            1 => return Some(()), // Exit
            2 => {
                // MovRegImm64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u64(bytecode, &mut pc)?;
                ctx.regs[dst] = imm;
            }
            3 => {
                // MovRegImm32 (zero-extends to 64-bit)
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)?;
                ctx.regs[dst] = imm as u64;
            }
            4 => {
                // MovRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                ctx.regs[dst] = ctx.regs[src];
            }
            5 => {
                // MovRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                ctx.regs[dst] = (ctx.regs[src] as u32) as u64;
            }
            6 => {
                // AddRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let (lhs, rhs) = (ctx.regs[dst], ctx.regs[src]);
                set_add_flags_64(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_add(rhs);
            }
            7 => {
                // AddRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let (lhs, rhs) = (ctx.regs[dst] as u32, ctx.regs[src] as u32);
                set_add_flags_32(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_add(rhs) as u64;
            }
            8 => {
                // AddRegImm64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u64(bytecode, &mut pc)?;
                let lhs = ctx.regs[dst];
                set_add_flags_64(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_add(imm);
            }
            9 => {
                // AddRegImm32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)?;
                let lhs = ctx.regs[dst] as u32;
                set_add_flags_32(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_add(imm) as u64;
            }
            10 => {
                // SubRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let (lhs, rhs) = (ctx.regs[dst], ctx.regs[src]);
                set_sub_flags_64(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_sub(rhs);
            }
            11 => {
                // SubRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let (lhs, rhs) = (ctx.regs[dst] as u32, ctx.regs[src] as u32);
                set_sub_flags_32(&mut ctx.rflags, lhs, rhs);
                ctx.regs[dst] = lhs.wrapping_sub(rhs) as u64;
            }
            12 => {
                // SubRegImm64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u64(bytecode, &mut pc)?;
                let lhs = ctx.regs[dst];
                set_sub_flags_64(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_sub(imm);
            }
            13 => {
                // SubRegImm32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)?;
                let lhs = ctx.regs[dst] as u32;
                set_sub_flags_32(&mut ctx.rflags, lhs, imm);
                ctx.regs[dst] = lhs.wrapping_sub(imm) as u64;
            }
            14 => {
                // ImulRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                ctx.regs[dst] = (ctx.regs[dst] as i64).wrapping_mul(ctx.regs[src] as i64) as u64;
            }
            15 => {
                // ImulRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                ctx.regs[dst] = ((ctx.regs[dst] as i32).wrapping_mul(ctx.regs[src] as i32) as u32) as u64;
            }
            16 => {
                // ImulRegImm32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)? as i32;
                ctx.regs[dst] = ((ctx.regs[src] as i32).wrapping_mul(imm) as u32) as u64;
            }
            17 => {
                // XorRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = ctx.regs[dst] ^ ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            18 => {
                // XorRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = (ctx.regs[dst] as u32) ^ (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            19 => {
                // XorRegImm32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)?;
                let res = (ctx.regs[dst] as u32) ^ imm;
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            20 => {
                // AndRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = ctx.regs[dst] & ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            21 => {
                // AndRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = (ctx.regs[dst] as u32) & (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            22 => {
                // AndRegImm32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let imm = read_u32(bytecode, &mut pc)?;
                let res = (ctx.regs[dst] as u32) & imm;
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            23 => {
                // OrRegReg64
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = ctx.regs[dst] | ctx.regs[src];
                set_logic_flags_64(&mut ctx.rflags, res);
                ctx.regs[dst] = res;
            }
            24 => {
                // OrRegReg32
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let src = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let res = (ctx.regs[dst] as u32) | (ctx.regs[src] as u32);
                set_logic_flags_32(&mut ctx.rflags, res);
                ctx.regs[dst] = res as u64;
            }
            25 => {
                // ShlRegImm
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let is_64 = read_u8(bytecode, &mut pc)? != 0;
                let cnt = read_u8(bytecode, &mut pc)?;
                if is_64 {
                    let res = ctx.regs[dst].wrapping_shl(cnt as u32);
                    set_logic_flags_64(&mut ctx.rflags, res);
                    ctx.regs[dst] = res;
                } else {
                    let res = (ctx.regs[dst] as u32).wrapping_shl(cnt as u32);
                    set_logic_flags_32(&mut ctx.rflags, res);
                    ctx.regs[dst] = res as u64;
                }
            }
            26 => {
                // ShrRegImm
                let dst = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let is_64 = read_u8(bytecode, &mut pc)? != 0;
                let cnt = read_u8(bytecode, &mut pc)?;
                if is_64 {
                    let res = ctx.regs[dst].wrapping_shr(cnt as u32);
                    set_logic_flags_64(&mut ctx.rflags, res);
                    ctx.regs[dst] = res;
                } else {
                    let res = (ctx.regs[dst] as u32).wrapping_shr(cnt as u32);
                    set_logic_flags_32(&mut ctx.rflags, res);
                    ctx.regs[dst] = res as u64;
                }
            }
            27 => {
                // CmpRegReg / TestRegReg (mode bit0 = is_64, bit1 = is_test)
                let lhs = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let rhs = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let mode = read_u8(bytecode, &mut pc)?;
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
                // CmpRegImm
                let lhs = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let is_64 = read_u8(bytecode, &mut pc)? != 0;
                let imm = read_u32(bytecode, &mut pc)? as i32;
                if is_64 {
                    set_sub_flags_64(&mut ctx.rflags, ctx.regs[lhs], (imm as i64) as u64);
                } else {
                    set_sub_flags_32(&mut ctx.rflags, ctx.regs[lhs] as u32, imm as u32);
                }
            }
            29 => {
                // Jmp
                let target = read_u16(bytecode, &mut pc)? as usize;
                pc = target;
            }
            30 => {
                // Jcc
                let cond = read_u8(bytecode, &mut pc)?;
                let target = read_u16(bytecode, &mut pc)? as usize;
                if eval_cond(ctx.rflags, cond) {
                    pc = target;
                }
            }
            31 => {
                // MemOp: (kind: u8, reg: u8, base: u8, index: u8, scale: u8, disp: i32)
                let kind = read_u8(bytecode, &mut pc)?;
                let reg = (read_u8(bytecode, &mut pc)? & 0x0F) as usize;
                let base = read_u8(bytecode, &mut pc)?;
                let index = read_u8(bytecode, &mut pc)?;
                let scale = read_u8(bytecode, &mut pc)?;
                let disp = read_u32(bytecode, &mut pc)? as i32;

                let mut addr = 0u64;
                if base < 16 {
                    addr = addr.wrapping_add(ctx.regs[base as usize]);
                }
                if index < 16 {
                    addr = addr.wrapping_add(ctx.regs[index as usize].wrapping_mul(scale as u64));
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
                        let imm = read_u32(bytecode, &mut pc)?;
                        core::ptr::write_unaligned(addr as *mut u32, imm);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    Some(())
}
