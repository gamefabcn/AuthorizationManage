pub mod directories;
pub mod export;
pub mod parser;
pub mod resource;
pub mod types;

pub use directories::*;
pub use parser::{parse_pe64, PeError};
pub use types::*;

use serde::Serialize;

/// High-level compatibility and structural summary of a PE32+ binary.
#[derive(Debug, Clone, Serialize)]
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

#[derive(Debug, Clone, Serialize)]
pub struct SectionReport {
    pub index: usize,
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub permissions: String,
    pub is_rwx: bool,
    pub shannon_entropy: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticFinding {
    pub severity: FindingSeverity,
    pub code: String,
    pub message: String,
}

/// Complete machine-readable PE32+ analysis & compatibility diagnostic report.
#[derive(Debug, Clone, Serialize)]
pub struct DeepPeReport {
    pub summary: PeInspectionReport,
    pub sections: Vec<SectionReport>,
    pub imports: Vec<ImportDll>,
    pub total_imported_functions: usize,
    pub exports: Option<ExportSummary>,
    pub relocations: Option<RelocSummary>,
    pub exceptions: Option<ExceptionSummary>,
    pub tls: Option<TlsSummary>,
    pub load_config: Option<LoadConfigSummary>,
    pub delay_imports: Vec<DelayImportDll>,
    pub preserved_rsrc_bytes: Option<usize>,
    pub relocated_edata_bytes: Option<usize>,
    pub findings: Vec<DiagnosticFinding>,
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

/// Performs deep PE32+ directory decoding, per-section entropy calculation, and compatibility checks.
pub fn analyze_pe64_deep(pe: &Pe64File) -> DeepPeReport {
    let summary = inspect_pe64(pe);
    let mut sections = Vec::with_capacity(pe.sections.len());
    let mut findings = Vec::new();

    for (idx, sec) in pe.sections.iter().enumerate() {
        let r = (sec.characteristics & IMAGE_SCN_MEM_READ) != 0;
        let w = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        let x = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        let perms = format!(
            "{}{}{}",
            if r { 'R' } else { '-' },
            if w { 'W' } else { '-' },
            if x { 'X' } else { '-' }
        );
        let is_rwx = w && x;
        let entropy = shannon_entropy(&sec.data);

        if is_rwx {
            findings.push(DiagnosticFinding {
                severity: FindingSeverity::Critical,
                code: "RWX_SECTION".into(),
                message: format!(
                    "Section '{}' is both writable and executable (violates W^X / triggers AV heuristics)",
                    sec.name_str()
                ),
            });
        }
        if entropy >= 7.2 && sec.data.len() >= 1024 {
            findings.push(DiagnosticFinding {
                severity: FindingSeverity::Warning,
                code: "HIGH_ENTROPY_SECTION".into(),
                message: format!(
                    "Section '{}' has high Shannon entropy ({:.3} bits/byte), likely compressed or encrypted",
                    sec.name_str(),
                    entropy
                ),
            });
        }

        sections.push(SectionReport {
            index: idx,
            name: sec.name_str(),
            virtual_address: sec.virtual_address,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            permissions: perms,
            is_rwx,
            shannon_entropy: entropy,
        });
    }

    let imports = parse_imports(pe);
    let total_imported_functions = imports.iter().map(|d| d.functions.len()).sum();
    let exports = parse_exports(pe);
    let relocations = parse_relocations(pe);
    let exceptions = parse_exceptions(pe);
    let tls = parse_tls(pe);
    let load_config = parse_load_config(pe);
    let delay_imports = parse_delay_imports(pe);
    let preserved_rsrc_bytes = resource::rebuild_preserved_resources(pe, 0x20000).map(|v| v.len());
    let relocated_edata_bytes = export::relocate_export_directory(pe, 0x30000).map(|v| v.len());

    // Automated compatibility & protection pre-flight diagnostics
    if summary.is_dll && !summary.has_relocs {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Critical,
            code: "DLL_MISSING_RELOC".into(),
            message: "DLL has no base relocation table (.reloc); loading at a non-preferred base will fail".into(),
        });
    }
    if summary.has_aslr && !summary.has_relocs {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Warning,
            code: "ASLR_WITHOUT_RELOC".into(),
            message: "DYNAMIC_BASE (ASLR) is enabled but .reloc directory is absent".into(),
        });
    }
    if !summary.has_nx {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Warning,
            code: "NO_NX_COMPAT".into(),
            message: "NX_COMPAT (DEP) flag is disabled in OptionalHeader.DllCharacteristics".into(),
        });
    }
    if summary.has_cfg {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Warning,
            code: "CFG_ENABLED".into(),
            message: "Control Flow Guard (CFG) is active; indirect control transfers must remain in valid CFG tables".into(),
        });
    }
    if let Some(ref t) = tls {
        if !t.callback_vas.is_empty() {
            findings.push(DiagnosticFinding {
                severity: FindingSeverity::Info,
                code: "TLS_CALLBACKS_PRESENT".into(),
                message: format!(
                    "{} static TLS callback(s) execute before EntryPoint",
                    t.callback_vas.len()
                ),
            });
        }
    }
    if let Some(ref exc) = exceptions {
        if !exc.is_sorted {
            findings.push(DiagnosticFinding {
                severity: FindingSeverity::Warning,
                code: "PDATA_UNSORTED".into(),
                message: "x64 .pdata RUNTIME_FUNCTION table is not sorted by BeginAddress".into(),
            });
        }
    }
    if summary.overlay_size > 0 {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Info,
            code: "OVERLAY_PRESENT".into(),
            message: format!(
                "PE contains {} bytes of trailing overlay data (e.g. debug symbols, installer payload, or archive)",
                summary.overlay_size
            ),
        });
    }
    if !delay_imports.is_empty() {
        findings.push(DiagnosticFinding {
            severity: FindingSeverity::Info,
            code: "DELAY_IMPORTS_PRESENT".into(),
            message: format!("Binary uses {} delay-loaded DLL(s)", delay_imports.len()),
        });
    }

    DeepPeReport {
        summary,
        sections,
        imports,
        total_imported_functions,
        exports,
        relocations,
        exceptions,
        tls,
        load_config,
        delay_imports,
        preserved_rsrc_bytes,
        relocated_edata_bytes,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_pe64(is_dll: bool, overlay: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        write_u16_le(&mut buf, 0, IMAGE_DOS_SIGNATURE);
        write_u32_le(&mut buf, 0x3C, 0x80);
        write_u32_le(&mut buf, 0x80, IMAGE_NT_SIGNATURE);

        write_u16_le(&mut buf, 0x84, IMAGE_FILE_MACHINE_AMD64);
        write_u16_le(&mut buf, 0x86, 1);
        write_u16_le(&mut buf, 0x94, 240);
        let chars = if is_dll { IMAGE_FILE_DLL | 0x0022 } else { 0x0022 };
        write_u16_le(&mut buf, 0x96, chars);

        write_u16_le(&mut buf, 0x98, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        write_u32_le(&mut buf, 0x98 + 16, 0x1000);
        write_u64_le(&mut buf, 0x98 + 24, 0x14000_0000);
        write_u32_le(&mut buf, 0x98 + 32, 0x1000);
        write_u32_le(&mut buf, 0x98 + 36, 0x200);
        write_u32_le(&mut buf, 0x98 + 56, 0x2000);
        write_u32_le(&mut buf, 0x98 + 60, 0x200);
        write_u16_le(&mut buf, 0x98 + 68, 3);
        write_u16_le(
            &mut buf,
            0x98 + 70,
            IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
        );
        write_u32_le(&mut buf, 0x98 + 108, 16);

        let s = 0x188;
        buf[s..s + 5].copy_from_slice(b".text");
        write_u32_le(&mut buf, s + 8, 0x100);
        write_u32_le(&mut buf, s + 12, 0x1000);
        write_u32_le(&mut buf, s + 16, 0x200);
        write_u32_le(&mut buf, s + 20, 0x200);
        write_u32_le(
            &mut buf,
            s + 36,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );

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

        let deep = analyze_pe64_deep(&pe);
        assert!(deep.findings.iter().any(|f| f.code == "DLL_MISSING_RELOC"));
        let json = serde_json::to_string_pretty(&deep).expect("json serialize failed");
        assert!(json.contains("\"DLL_MISSING_RELOC\""));
    }

    #[test]
    fn test_shannon_entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0xAA; 1024]), 0.0);
        let uniform: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.001);
    }
}
