//! Core PE/COFF binary structures, constants, and `PeArch` abstraction (x64 MVP + x86 extensible).

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

pub const IMAGE_FILE_DLL: u16 = 0x2000;

pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

// Data directory indices
pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_RESOURCE: usize = 2;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_SECURITY: usize = 4;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_BOUND_IMPORT: usize = 11;
pub const DIR_IAT: usize = 12;
pub const DIR_DELAY_IMPORT: usize = 13;
pub const DIR_COM_DESCRIPTOR: usize = 14;

// Section characteristics
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const IMAGE_REL_BASED_DIR64: u16 = 10;

/// Target PE architecture abstraction (MVP implements X64; X86 reserved for future expansion).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeArch {
    X64,
    X86,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
    pub data: Vec<u8>,
}

impl Section {
    pub fn name_str(&self) -> String {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }

    pub fn is_executable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
    }
}

#[derive(Clone, Debug)]
pub struct Pe64File {
    pub arch: PeArch,
    pub dos_stub: Vec<u8>, // Full DOS header + DOS stub up to e_lfanew
    pub e_lfanew: u32,
    pub machine: u16,
    pub time_date_stamp: u32,
    pub characteristics: u16,
    pub optional_header_raw: Vec<u8>, // Full OptionalHeader64 (usually 240 bytes)
    pub image_base: u64,
    pub address_of_entry_point: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_directories: [DataDirectory; 16],
    pub sections: Vec<Section>,
    pub overlay: Vec<u8>,
}

impl Pe64File {
    pub fn is_dll(&self) -> bool {
        (self.characteristics & IMAGE_FILE_DLL) != 0
    }

    pub fn rva_to_section_offset(&self, rva: u32) -> Option<(usize, usize)> {
        for (idx, sec) in self.sections.iter().enumerate() {
            let span = sec.virtual_size.max(sec.size_of_raw_data);
            if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
                return Some((idx, (rva - sec.virtual_address) as usize));
            }
        }
        None
    }

    pub fn read_slice_at_rva(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let (idx, off) = self.rva_to_section_offset(rva)?;
        let data = &self.sections[idx].data;
        if off + len <= data.len() {
            Some(&data[off..off + len])
        } else {
            None
        }
    }

    pub fn read_cstr_at_rva(&self, rva: u32) -> Option<Vec<u8>> {
        let (idx, off) = self.rva_to_section_offset(rva)?;
        let data = &self.sections[idx].data;
        if off >= data.len() {
            return None;
        }
        let nul = data[off..].iter().position(|&b| b == 0)?;
        Some(data[off..off + nul + 1].to_vec())
    }
}

pub fn align_up(val: u32, align: u32) -> u32 {
    if align == 0 {
        return val;
    }
    (val.wrapping_add(align - 1)) & !(align - 1)
}

pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

pub fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Computes the standard Windows PE CheckSum (identical to `imagehlp!CheckSumMappedFile`).
pub fn compute_pe_checksum(data: &[u8], checksum_field_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        if i == checksum_field_offset || i == checksum_field_offset + 2 {
            i += 2;
            continue;
        }
        let word = u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }
    if i < data.len() {
        sum += data[i] as u64;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    (sum as u32).wrapping_add(data.len() as u32)
}
