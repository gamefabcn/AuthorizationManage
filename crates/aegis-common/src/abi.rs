//! Shared binary ABI structures between Packer (host) and Runtime Stub (Windows x64).

pub const STUB_CONFIG_MAGIC: u32 = 0x5347_4541; // "AEGS"

pub const FLAG_IS_DLL: u32 = 1 << 0;
pub const FLAG_ANTI_DEBUG: u32 = 1 << 1;
pub const FLAG_CHECK_CRC: u32 = 1 << 2;
pub const FLAG_HAS_VM: u32 = 1 << 3;
pub const FLAG_COMPRESSED: u32 = 1 << 4;

pub const SEC_FLAG_COMPRESSED: u32 = 1 << 0;
pub const SEC_FLAG_ENCRYPTED: u32 = 1 << 1;

/// Fixed 16-byte marker signatures emitted by `aegis-sdk`.
/// Both begin with `EB 0E` (`jmp short +14`) so un-packed binaries safely skip over the ASCII tag.
pub const VM_START_MARKER: [u8; 16] = *b"\xEB\x0EAEGIS_VM_START";
pub const VM_END_MARKER: [u8; 16] = *b"\xEB\x0EAEGIS_VM_END__";

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct StubConfig {
    pub magic: u32,
    pub flags: u32,
    pub preferred_image_base: u64,
    pub original_oep_rva: u32,
    pub original_import_rva: u32,
    pub original_import_size: u32,
    pub original_reloc_rva: u32,
    pub original_reloc_size: u32,
    pub original_tls_rva: u32,
    pub original_pdata_rva: u32,
    pub original_pdata_size: u32,
    pub stub_rva: u32,
    pub stub_code_size: u32,
    pub init_state_rva: u32,
    pub section_count: u32,
    pub section_table_offset: u32,
    pub vm_count: u32,
    pub vm_table_offset: u32,
    pub chacha_key: [u8; 32],
    pub chacha_nonce: [u8; 12],
    pub stub_code_crc32: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PackedSectionDesc {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_unpacked_size: u32,
    pub packed_data_offset: u32,
    pub packed_data_size: u32,
    pub characteristics: u32,
    pub crc32: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VmBlockDesc {
    pub block_id: u32,
    pub resume_rva: u32,
    pub bytecode_offset: u32,
    pub bytecode_size: u32,
    /// Maps wire opcode (0..32) -> canonical `VmOpcode` discriminant (0..32).
    pub opcode_decode_map: [u8; 32],
    pub nonce: [u8; 12],
}
