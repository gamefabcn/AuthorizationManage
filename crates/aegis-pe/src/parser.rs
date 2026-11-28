//! PE32+ (x64) parser with validation and Overlay extraction.

use crate::types::*;

#[derive(Debug)]
pub enum PeError {
    TooShort,
    InvalidDosSignature,
    InvalidNtSignature,
    UnsupportedArchitecture(u16),
    UnsupportedOptionalMagic(u16),
    DotNetNotSupported,
    InvalidSectionTable,
    RebuildError(String),
}

impl std::fmt::Display for PeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeError::TooShort => write!(f, "input file is truncated or too small to be a valid PE"),
            PeError::InvalidDosSignature => write!(f, "missing MZ DOS signature"),
            PeError::InvalidNtSignature => write!(f, "missing PE\\0\\0 NT signature"),
            PeError::UnsupportedArchitecture(m) => write!(
                f,
                "unsupported machine {:#x} (MVP supports x86-64 / 0x8664)",
                m
            ),
            PeError::UnsupportedOptionalMagic(m) => {
                write!(f, "unsupported OptionalHeader magic {:#x} (expected PE32+ 0x20B)", m)
            }
            PeError::DotNetNotSupported => {
                write!(f, "pure .NET/CLR assemblies are not supported by native PE protector")
            }
            PeError::InvalidSectionTable => write!(f, "corrupted section header table"),
            PeError::RebuildError(msg) => write!(f, "PE rebuild error: {}", msg),
        }
    }
}

impl std::error::Error for PeError {}

pub fn parse_pe64(raw: &[u8]) -> Result<Pe64File, PeError> {
    if raw.len() < 0x40 {
        return Err(PeError::TooShort);
    }
    if read_u16_le(raw, 0).ok_or(PeError::TooShort)? != IMAGE_DOS_SIGNATURE {
        return Err(PeError::InvalidDosSignature);
    }
    let e_lfanew = read_u32_le(raw, 0x3C).ok_or(PeError::TooShort)?;
    let nt_off = e_lfanew as usize;
    if nt_off + 24 > raw.len() {
        return Err(PeError::TooShort);
    }
    if read_u32_le(raw, nt_off).ok_or(PeError::TooShort)? != IMAGE_NT_SIGNATURE {
        return Err(PeError::InvalidNtSignature);
    }

    let fh_off = nt_off + 4;
    let machine = read_u16_le(raw, fh_off).ok_or(PeError::TooShort)?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(PeError::UnsupportedArchitecture(machine));
    }
    let number_of_sections = read_u16_le(raw, fh_off + 2).ok_or(PeError::TooShort)? as usize;
    let time_date_stamp = read_u32_le(raw, fh_off + 4).ok_or(PeError::TooShort)?;
    let size_of_optional_header = read_u16_le(raw, fh_off + 16).ok_or(PeError::TooShort)? as usize;
    let characteristics = read_u16_le(raw, fh_off + 18).ok_or(PeError::TooShort)?;

    let opt_off = fh_off + 20;
    if opt_off + size_of_optional_header > raw.len() || size_of_optional_header < 112 {
        return Err(PeError::TooShort);
    }

    let magic = read_u16_le(raw, opt_off).ok_or(PeError::TooShort)?;
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return Err(PeError::UnsupportedOptionalMagic(magic));
    }

    let address_of_entry_point = read_u32_le(raw, opt_off + 16).ok_or(PeError::TooShort)?;
    let image_base = read_u64_le(raw, opt_off + 24).ok_or(PeError::TooShort)?;
    let section_alignment = read_u32_le(raw, opt_off + 32).ok_or(PeError::TooShort)?;
    let file_alignment = read_u32_le(raw, opt_off + 36).ok_or(PeError::TooShort)?;
    let size_of_image = read_u32_le(raw, opt_off + 56).ok_or(PeError::TooShort)?;
    let size_of_headers = read_u32_le(raw, opt_off + 60).ok_or(PeError::TooShort)?;
    let subsystem = read_u16_le(raw, opt_off + 68).ok_or(PeError::TooShort)?;
    let dll_characteristics = read_u16_le(raw, opt_off + 70).ok_or(PeError::TooShort)?;
    let num_rva_and_sizes = read_u32_le(raw, opt_off + 108).ok_or(PeError::TooShort)? as usize;

    let mut data_directories = [DataDirectory::default(); 16];
    let dir_count = num_rva_and_sizes.min(16);
    for (i, slot) in data_directories.iter_mut().enumerate().take(dir_count) {
        let d_off = opt_off + 112 + i * 8;
        if d_off + 8 <= opt_off + size_of_optional_header {
            slot.virtual_address = read_u32_le(raw, d_off).unwrap_or(0);
            slot.size = read_u32_le(raw, d_off + 4).unwrap_or(0);
        }
    }

    if data_directories[DIR_COM_DESCRIPTOR].virtual_address != 0 {
        return Err(PeError::DotNetNotSupported);
    }

    let sec_table_off = opt_off + size_of_optional_header;
    if sec_table_off + number_of_sections * 40 > raw.len() {
        return Err(PeError::InvalidSectionTable);
    }

    let mut sections = Vec::with_capacity(number_of_sections);
    let mut max_raw_end = size_of_headers as usize;

    for i in 0..number_of_sections {
        let s_off = sec_table_off + i * 40;
        let mut name = [0u8; 8];
        name.copy_from_slice(&raw[s_off..s_off + 8]);
        let virtual_size = read_u32_le(raw, s_off + 8).unwrap();
        let virtual_address = read_u32_le(raw, s_off + 12).unwrap();
        let size_of_raw_data = read_u32_le(raw, s_off + 16).unwrap();
        let pointer_to_raw_data = read_u32_le(raw, s_off + 20).unwrap();
        let sec_chars = read_u32_le(raw, s_off + 36).unwrap();

        let data = if size_of_raw_data > 0 && pointer_to_raw_data > 0 {
            let start = pointer_to_raw_data as usize;
            let end = (start + size_of_raw_data as usize).min(raw.len());
            if end > max_raw_end {
                max_raw_end = end;
            }
            if start < raw.len() {
                raw[start..end].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        sections.push(Section {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics: sec_chars,
            data,
        });
    }

    let overlay = if max_raw_end < raw.len() {
        raw[max_raw_end..].to_vec()
    } else {
        Vec::new()
    };

    Ok(Pe64File {
        arch: PeArch::X64,
        dos_stub: raw[..nt_off].to_vec(),
        e_lfanew,
        machine,
        time_date_stamp,
        characteristics,
        optional_header_raw: raw[opt_off..opt_off + size_of_optional_header].to_vec(),
        image_base,
        address_of_entry_point,
        section_alignment,
        file_alignment,
        size_of_image,
        size_of_headers,
        subsystem,
        dll_characteristics,
        data_directories,
        sections,
        overlay,
    })
}
