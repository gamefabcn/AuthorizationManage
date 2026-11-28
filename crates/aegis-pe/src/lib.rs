pub mod export;
pub mod parser;
pub mod resource;
pub mod types;

pub use parser::{parse_pe64, PeError};
pub use types::*;

/// High-level compatibility and structural summary of a PE32+ binary.
#[derive(Debug, Clone)]
pub struct PeInspectionReport {
    pub is_dll: bool,
    pub image_base: u64,
    pub entry_point_rva: u32,
    pub section_count: usize,
    pub has_aslr: bool,
    pub has_nx: bool,
    pub has_cfg: bool,
    pub has_exports: bool,
    pub has_imports: bool,
    pub has_resources: bool,
    pub has_exceptions: bool,
    pub has_relocs: bool,
    pub has_tls: bool,
    pub has_load_config: bool,
    pub has_delay_imports: bool,
    pub overlay_size: usize,
}

pub fn inspect_pe64(pe: &Pe64File) -> PeInspectionReport {
    let dir_present = |idx: usize| pe.data_directories[idx].virtual_address != 0;
    PeInspectionReport {
        is_dll: pe.is_dll(),
        image_base: pe.image_base,
        entry_point_rva: pe.address_of_entry_point,
        section_count: pe.sections.len(),
        has_aslr: (pe.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
        has_nx: (pe.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
        has_cfg: (pe.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
        has_exports: dir_present(DIR_EXPORT),
        has_imports: dir_present(DIR_IMPORT),
        has_resources: dir_present(DIR_RESOURCE),
        has_exceptions: dir_present(DIR_EXCEPTION),
        has_relocs: dir_present(DIR_BASERELOC),
        has_tls: dir_present(DIR_TLS),
        has_load_config: dir_present(DIR_LOAD_CONFIG),
        has_delay_imports: dir_present(DIR_DELAY_IMPORT),
        overlay_size: pe.overlay.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a minimal synthetic PE32+ image in memory for parser unit tests.
    fn build_minimal_pe64(is_dll: bool, overlay: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        // DOS header
        write_u16_le(&mut buf, 0, IMAGE_DOS_SIGNATURE);
        write_u32_le(&mut buf, 0x3C, 0x80); // e_lfanew = 0x80

        // NT signature
        write_u32_le(&mut buf, 0x80, IMAGE_NT_SIGNATURE);

        // COFF File Header at 0x84
        write_u16_le(&mut buf, 0x84, IMAGE_FILE_MACHINE_AMD64);
        write_u16_le(&mut buf, 0x86, 1); // NumberOfSections
        write_u16_le(&mut buf, 0x94, 240); // SizeOfOptionalHeader
        let chars = if is_dll { IMAGE_FILE_DLL | 0x0022 } else { 0x0022 };
        write_u16_le(&mut buf, 0x96, chars);

        // Optional Header64 at 0x98
        write_u16_le(&mut buf, 0x98, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        write_u32_le(&mut buf, 0x98 + 16, 0x1000); // AddressOfEntryPoint
        write_u64_le(&mut buf, 0x98 + 24, 0x14000_0000); // ImageBase
        write_u32_le(&mut buf, 0x98 + 32, 0x1000); // SectionAlignment
        write_u32_le(&mut buf, 0x98 + 36, 0x200); // FileAlignment
        write_u32_le(&mut buf, 0x98 + 56, 0x2000); // SizeOfImage
        write_u32_le(&mut buf, 0x98 + 60, 0x200); // SizeOfHeaders
        write_u16_le(&mut buf, 0x98 + 68, 3); // Console subsystem
        write_u16_le(
            &mut buf,
            0x98 + 70,
            IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
        );
        write_u32_le(&mut buf, 0x98 + 108, 16); // NumberOfRvaAndSizes

        // Section Header 0 (.text) at 0x98 + 240 = 0x188
        let s = 0x188;
        buf[s..s + 5].copy_from_slice(b".text");
        write_u32_le(&mut buf, s + 8, 0x100); // VirtualSize
        write_u32_le(&mut buf, s + 12, 0x1000); // VirtualAddress
        write_u32_le(&mut buf, s + 16, 0x200); // SizeOfRawData
        write_u32_le(&mut buf, s + 20, 0x200); // PointerToRawData
        write_u32_le(
            &mut buf,
            s + 36,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );

        // Put a ret instruction in .text
        buf[0x200] = 0xC3;
        buf.extend_from_slice(overlay);
        buf
    }

    #[test]
    fn test_parse_minimal_exe_and_overlay() {
        let raw = build_minimal_pe64(false, b"OVERLAY_DATA");
        let pe = parse_pe64(&raw).expect("failed to parse synthetic PE64");
        assert!(!pe.is_dll());
        assert_eq!(pe.image_base, 0x14000_0000);
        assert_eq!(pe.address_of_entry_point, 0x1000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name_str(), ".text");
        assert_eq!(pe.overlay, b"OVERLAY_DATA");

        let report = inspect_pe64(&pe);
        assert!(report.has_aslr);
        assert!(report.has_nx);
        assert_eq!(report.overlay_size, 12);
    }

    #[test]
    fn test_parse_minimal_dll_and_checksum() {
        let mut raw = build_minimal_pe64(true, &[]);
        let pe = parse_pe64(&raw).expect("failed to parse synthetic DLL");
        assert!(pe.is_dll());
        let csum = compute_pe_checksum(&raw, 0x98 + 64);
        write_u32_le(&mut raw, 0x98 + 64, csum);
        assert_eq!(compute_pe_checksum(&raw, 0x98 + 64), csum);
    }
}
