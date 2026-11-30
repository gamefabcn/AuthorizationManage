//! Explicitly linkable Aegis L3 VM Runtime (Rust API + Windows x64 C/C++ FFI).
//!
//! Supports `.avm` v1 and hardened `.avm` v2 packages (48-opcode random permutation +
//! 16-register random bijection + dynamic position-dependent rolling byte key + ChaCha20).

use aegis_common::crypto::chacha20_apply;
use aegis_common::vm_isa::{execute_vm_hardened, VmContext, IDENTITY_REG_MAP, VM_OPCODE_COUNT};

pub const AVM_MAGIC: [u8; 4] = *b"AVM1";

pub const AEGIS_VM_OK: i32 = 0;
pub const AEGIS_VM_ERR_NULL_ARG: i32 = -1;
pub const AEGIS_VM_ERR_BAD_PACKAGE: i32 = -2;
pub const AEGIS_VM_ERR_EXEC_FAILED: i32 = -3;

#[derive(Clone, Debug)]
pub struct AvmPackage {
    pub version: u16,
    pub nonce: [u8; 12],
    pub opcode_decode_map: [u8; VM_OPCODE_COUNT],
    pub reg_decode_map: [u8; 16],
    pub rolling_seed: u64,
    pub encrypted_bytecode: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmRuntimeError {
    InvalidMagic,
    UnsupportedVersion(u16),
    OpcodeCountMismatch(u16),
    Truncated,
    ExecutionFailed,
}

impl std::fmt::Display for VmRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VmRuntimeError::InvalidMagic => write!(f, "invalid AVM package magic (expected AVM1)"),
            VmRuntimeError::UnsupportedVersion(v) => write!(f, "unsupported AVM version {}", v),
            VmRuntimeError::OpcodeCountMismatch(n) => {
                write!(f, "AVM opcode count {} != {}", n, VM_OPCODE_COUNT)
            }
            VmRuntimeError::Truncated => write!(f, "truncated AVM binary package"),
            VmRuntimeError::ExecutionFailed => write!(f, "VM bytecode execution fault"),
        }
    }
}

impl std::error::Error for VmRuntimeError {}

impl AvmPackage {
    pub fn decode(raw: &[u8]) -> Result<Self, VmRuntimeError> {
        let base_header = 4 + 2 + 2 + 12 + VM_OPCODE_COUNT;
        if raw.len() < base_header + 4 {
            return Err(VmRuntimeError::Truncated);
        }
        if raw[0..4] != AVM_MAGIC {
            return Err(VmRuntimeError::InvalidMagic);
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != 1 && version != 2 {
            return Err(VmRuntimeError::UnsupportedVersion(version));
        }
        let op_count = u16::from_le_bytes([raw[6], raw[7]]);
        if op_count as usize != VM_OPCODE_COUNT {
            return Err(VmRuntimeError::OpcodeCountMismatch(op_count));
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[8..20]);

        let mut opcode_decode_map = [0u8; VM_OPCODE_COUNT];
        opcode_decode_map.copy_from_slice(&raw[20..20 + VM_OPCODE_COUNT]);

        let mut cur = 20 + VM_OPCODE_COUNT;
        let (reg_decode_map, rolling_seed) = if version == 2 {
            if raw.len() < cur + 16 + 8 + 4 {
                return Err(VmRuntimeError::Truncated);
            }
            let mut reg_map = [0u8; 16];
            reg_map.copy_from_slice(&raw[cur..cur + 16]);
            cur += 16;
            let seed = u64::from_le_bytes(raw[cur..cur + 8].try_into().unwrap());
            cur += 8;
            (reg_map, seed)
        } else {
            (IDENTITY_REG_MAP, 0u64)
        };

        let bc_len = u32::from_le_bytes(raw[cur..cur + 4].try_into().unwrap()) as usize;
        let bc_start = cur + 4;
        if raw.len() < bc_start + bc_len {
            return Err(VmRuntimeError::Truncated);
        }

        Ok(Self {
            version,
            nonce,
            opcode_decode_map,
            reg_decode_map,
            rolling_seed,
            encrypted_bytecode: raw[bc_start..bc_start + bc_len].to_vec(),
        })
    }

    /// Decrypts the outer ChaCha20 layer into a rolling-masked buffer, executes on-the-fly with
    /// `execute_vm_hardened`, and wipes the buffer before returning.
    pub fn execute(&self, ctx: &mut VmContext, key: &[u8; 32]) -> Result<(), VmRuntimeError> {
        let mut masked_buf = self.encrypted_bytecode.clone();
        chacha20_apply(key, &self.nonce, 1, &mut masked_buf);

        let mut scratch_stack = [0u64; 256];
        let provided_rsp = ctx.regs[4];
        if provided_rsp == 0 {
            ctx.regs[4] = unsafe { scratch_stack.as_mut_ptr().add(scratch_stack.len()) as u64 };
        }

        let ok = unsafe {
            execute_vm_hardened(
                ctx,
                &masked_buf,
                &self.opcode_decode_map,
                &self.reg_decode_map,
                self.rolling_seed,
            )
        };

        for b in &mut masked_buf {
            unsafe { core::ptr::write_volatile(b, 0) };
        }

        if provided_rsp == 0 {
            ctx.regs[4] = 0;
        }

        if ok {
            Ok(())
        } else {
            Err(VmRuntimeError::ExecutionFailed)
        }
    }
}

/// Convenience helper: invokes an `.avm` package using standard Windows x64 register convention
/// (`RCX = arg0, RDX = arg1, R8 = arg2, R9 = arg3`) and returns `RAX`.
pub fn execute_win64_call(
    pkg: &AvmPackage,
    key: &[u8; 32],
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> Result<u64, VmRuntimeError> {
    let mut ctx = VmContext::default();
    ctx.regs[1] = arg0; // RCX
    ctx.regs[2] = arg1; // RDX
    ctx.regs[8] = arg2; // R8
    ctx.regs[9] = arg3; // R9
    pkg.execute(&mut ctx, key)?;
    Ok(ctx.regs[0]) // RAX
}

/// C/C++ FFI entrypoint for executing an `.avm` bytecode package with up to 4 Windows x64 args.
///
/// # Safety
/// `pkg_bytes` must point to `pkg_len` readable bytes; `key_32` must point to 32 readable bytes;
/// `out_rax` must be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn aegis_vm_run_u64(
    pkg_bytes: *const u8,
    pkg_len: usize,
    key_32: *const u8,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    out_rax: *mut u64,
) -> i32 {
    if pkg_bytes.is_null() || key_32.is_null() || out_rax.is_null() {
        return AEGIS_VM_ERR_NULL_ARG;
    }
    let slice = core::slice::from_raw_parts(pkg_bytes, pkg_len);
    let mut key = [0u8; 32];
    core::ptr::copy_nonoverlapping(key_32, key.as_mut_ptr(), 32);

    let Ok(pkg) = AvmPackage::decode(slice) else {
        return AEGIS_VM_ERR_BAD_PACKAGE;
    };
    match execute_win64_call(&pkg, &key, arg0, arg1, arg2, arg3) {
        Ok(rax) => {
            *out_rax = rax;
            AEGIS_VM_OK
        }
        Err(_) => AEGIS_VM_ERR_EXEC_FAILED,
    }
}
