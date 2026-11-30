//! Semantics-preserving VM IR obfuscation passes:
//! 1. **Constant Splitting** (flag-liveness-safe): hides immediate constants via randomized XOR masks.
//! 2. **Basic-Block Shuffling & NOP Jitter**: breaks linear CFG layout while preserving exact execution semantics.

use crate::lifter::VmIr;
use rand::seq::SliceRandom;
use rand::Rng;
use std::collections::{BTreeSet, HashMap};

/// Applies all VM IR obfuscation passes while guaranteeing identical architectural behavior:
/// 1. Flag-safe Constant Splitting
/// 2. Flag-safe Polymorphic MBA Arithmetic Substitution
/// 3. Basic-Block Shuffling & NOP Jitter
pub fn obfuscate_vm_ir(ir: &[VmIr]) -> Vec<VmIr> {
    let split = pass_constant_splitting(ir);
    let mba = pass_mba_arithmetic(&split);
    pass_shuffle_basic_blocks(&mba)
}

/// Returns true if an instruction reads `RFLAGS`.
fn reads_flags(op: &VmIr) -> bool {
    matches!(op, VmIr::Jcc(..) | VmIr::Cmovcc(..) | VmIr::Setcc(..))
}

/// Returns true if an instruction unconditionally overwrites arithmetic/logic flags (`ZF/SF/CF/OF`).
fn clobbers_all_cond_flags(op: &VmIr) -> bool {
    matches!(
        op,
        VmIr::AddRegReg64(..)
            | VmIr::AddRegReg32(..)
            | VmIr::AddRegImm64(..)
            | VmIr::AddRegImm32(..)
            | VmIr::SubRegReg64(..)
            | VmIr::SubRegReg32(..)
            | VmIr::SubRegImm64(..)
            | VmIr::SubRegImm32(..)
            | VmIr::XorRegReg64(..)
            | VmIr::XorRegReg32(..)
            | VmIr::XorRegImm32(..)
            | VmIr::XorRegImm64(..)
            | VmIr::AndRegReg64(..)
            | VmIr::AndRegReg32(..)
            | VmIr::AndRegImm32(..)
            | VmIr::OrRegReg64(..)
            | VmIr::OrRegReg32(..)
            | VmIr::OrRegImm32(..)
            | VmIr::CmpRegReg(..)
            | VmIr::TestRegReg(..)
            | VmIr::CmpRegImm(..)
            | VmIr::TestRegImm(..)
            | VmIr::NegReg(..)
    )
}

/// Checks whether it is safe to clobber flags immediately after instruction `idx`.
/// Conservatively walks forward inside the straight-line block until a flag clobber, Exit, or branch.
fn is_flags_dead_after(ir: &[VmIr], idx: usize) -> bool {
    for op in ir.iter().skip(idx + 1) {
        if reads_flags(op) {
            return false;
        }
        if clobbers_all_cond_flags(op) || matches!(op, VmIr::Exit) {
            return true;
        }
        if matches!(op, VmIr::Jmp(_)) {
            return false;
        }
    }
    true
}

/// Pass 1: Splits `MovRegImm32(d, c)` and `MovRegImm64(d, c)` into randomized
/// `MovRegImm(d, c ^ mask); XorRegImm(d, mask)` whenever RFLAGS is provably dead.
pub fn pass_constant_splitting(ir: &[VmIr]) -> Vec<VmIr> {
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(ir.len() * 2);
    let mut old_to_new: Vec<usize> = Vec::with_capacity(ir.len());

    for (i, op) in ir.iter().enumerate() {
        old_to_new.push(out.len());
        match *op {
            VmIr::MovRegImm32(d, c) if is_flags_dead_after(ir, i) => {
                let mask: u32 = rng.gen();
                out.push(VmIr::MovRegImm32(d, c ^ mask));
                out.push(VmIr::XorRegImm32(d, mask));
            }
            VmIr::MovRegImm64(d, c) if is_flags_dead_after(ir, i) => {
                let mask: u64 = rng.gen();
                out.push(VmIr::MovRegImm64(d, c ^ mask));
                out.push(VmIr::XorRegImm64(d, mask));
            }
            ref other => out.push(other.clone()),
        }
    }

    for op in &mut out {
        match op {
            VmIr::Jmp(t) => *t = old_to_new[*t],
            VmIr::Jcc(_, t) => *t = old_to_new[*t],
            _ => {}
        }
    }

    out
}

/// Pass 2: Polymorphic Mixed Boolean-Arithmetic (MBA) substitution when RFLAGS is dead.
/// Rewrites immediate `ADD`/`SUB`/`XOR` into randomized algebraically equivalent sequences:
/// - `x + c == ~(~x - c)` or `(x + k) + (c - k)`
/// - `x - c == ~(~x + c)` or `(x - k) - (c - k)`
/// - `x ^ c == (x ^ k) ^ (c ^ k)`
pub fn pass_mba_arithmetic(ir: &[VmIr]) -> Vec<VmIr> {
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(ir.len() * 2);
    let mut old_to_new: Vec<usize> = Vec::with_capacity(ir.len());

    for (i, op) in ir.iter().enumerate() {
        old_to_new.push(out.len());
        match *op {
            VmIr::AddRegImm32(d, c) if is_flags_dead_after(ir, i) => {
                if rng.gen_bool(0.5) {
                    out.push(VmIr::NotReg(d, false));
                    out.push(VmIr::SubRegImm32(d, c));
                    out.push(VmIr::NotReg(d, false));
                } else {
                    let k: u32 = rng.gen();
                    out.push(VmIr::AddRegImm32(d, k));
                    out.push(VmIr::AddRegImm32(d, c.wrapping_sub(k)));
                }
            }
            VmIr::SubRegImm32(d, c) if is_flags_dead_after(ir, i) => {
                if rng.gen_bool(0.5) {
                    out.push(VmIr::NotReg(d, false));
                    out.push(VmIr::AddRegImm32(d, c));
                    out.push(VmIr::NotReg(d, false));
                } else {
                    let k: u32 = rng.gen();
                    out.push(VmIr::SubRegImm32(d, k));
                    out.push(VmIr::SubRegImm32(d, c.wrapping_sub(k)));
                }
            }
            VmIr::XorRegImm32(d, c) if is_flags_dead_after(ir, i) => {
                let k: u32 = rng.gen();
                out.push(VmIr::XorRegImm32(d, k));
                out.push(VmIr::XorRegImm32(d, c ^ k));
            }
            ref other => out.push(other.clone()),
        }
    }

    for op in &mut out {
        match op {
            VmIr::Jmp(t) => *t = old_to_new[*t],
            VmIr::Jcc(_, t) => *t = old_to_new[*t],
            _ => {}
        }
    }

    out
}

/// Pass 2: Splits IR into basic blocks, adds explicit fallthrough jumps, inserts randomized NOP
/// padding, shuffles all non-entry basic blocks, and remaps all jump targets.
pub fn pass_shuffle_basic_blocks(ir: &[VmIr]) -> Vec<VmIr> {
    if ir.len() <= 2 {
        return ir.to_vec();
    }

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (i, op) in ir.iter().enumerate() {
        match *op {
            VmIr::Jmp(t) | VmIr::Jcc(_, t) => {
                leaders.insert(t);
                if i + 1 < ir.len() {
                    leaders.insert(i + 1);
                }
            }
            VmIr::Exit => {
                if i + 1 < ir.len() {
                    leaders.insert(i + 1);
                }
            }
            _ => {}
        }
    }

    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    // Map old IR index (at block start) -> block_id
    let mut start_to_block: HashMap<usize, usize> = HashMap::new();
    for (blk_id, &start) in leader_vec.iter().enumerate() {
        start_to_block.insert(start, blk_id);
    }

    struct BasicBlock {
        ops: Vec<VmIr>,
        /// Optional fallthrough block ID if block does not end in Jmp/Exit.
        fallthrough: Option<usize>,
    }

    let mut blocks: Vec<BasicBlock> = Vec::with_capacity(leader_vec.len());
    for (blk_id, &start) in leader_vec.iter().enumerate() {
        let end = if blk_id + 1 < leader_vec.len() {
            leader_vec[blk_id + 1]
        } else {
            ir.len()
        };
        let ops = ir[start..end].to_vec();
        let ends_unconditional = matches!(ops.last(), Some(VmIr::Jmp(_) | VmIr::Exit));
        let fallthrough = if !ends_unconditional && blk_id + 1 < leader_vec.len() {
            Some(blk_id + 1)
        } else {
            None
        };
        blocks.push(BasicBlock { ops, fallthrough });
    }

    // Keep block 0 first (VM execution starts at pc = 0), shuffle blocks 1..N
    let mut order: Vec<usize> = (0..blocks.len()).collect();
    if order.len() > 2 {
        let mut rng = rand::thread_rng();
        order[1..].shuffle(&mut rng);
    }

    let mut rng = rand::thread_rng();
    let mut out: Vec<VmIr> = Vec::with_capacity(ir.len() * 2);
    let mut block_new_start: HashMap<usize, usize> = HashMap::new();
    let mut pending_block_patches: Vec<(usize, usize)> = Vec::new(); // (out_idx, target_block_id)

    for (pos_in_order, &blk_id) in order.iter().enumerate() {
        block_new_start.insert(blk_id, out.len());
        let blk = &blocks[blk_id];

        // Optional leading NOP jitter inside non-entry blocks (0..=2 NOPs)
        if blk_id != 0 {
            let nops = rng.gen_range(0..=2);
            for _ in 0..nops {
                out.push(VmIr::Nop);
            }
        }

        for op in &blk.ops {
            let out_idx = out.len();
            match *op {
                VmIr::Jmp(old_target) => {
                    let target_blk = start_to_block[&old_target];
                    pending_block_patches.push((out_idx, target_blk));
                    out.push(VmIr::Jmp(0));
                }
                VmIr::Jcc(cond, old_target) => {
                    let target_blk = start_to_block[&old_target];
                    pending_block_patches.push((out_idx, target_blk));
                    out.push(VmIr::Jcc(cond, 0));
                }
                ref other => out.push(other.clone()),
            }
        }

        if let Some(ft_blk) = blk.fallthrough {
            // Only emit explicit Jmp if the next scheduled block isn't already `ft_blk`
            let next_scheduled = order.get(pos_in_order + 1).copied();
            if next_scheduled != Some(ft_blk) {
                let out_idx = out.len();
                pending_block_patches.push((out_idx, ft_blk));
                out.push(VmIr::Jmp(0));
            }
        }
    }

    for (out_idx, target_blk) in pending_block_patches {
        let target_ir_idx = block_new_start[&target_blk];
        match &mut out[out_idx] {
            VmIr::Jmp(t) => *t = target_ir_idx,
            VmIr::Jcc(_, t) => *t = target_ir_idx,
            _ => unreachable!(),
        }
    }

    out
}
