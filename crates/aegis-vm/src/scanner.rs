//! Scans executable sections for `AEGIS_VM_START` / `AEGIS_VM_END` marker pairs.

use aegis_common::abi::{VM_END_MARKER, VM_START_MARKER};

#[derive(Clone, Debug)]
pub struct VmRegion {
    pub section_index: usize,
    /// Offset of `VM_START_MARKER` within the section bytes.
    pub start_offset: usize,
    /// Offset of the protected x64 code (immediately after `VM_START_MARKER`).
    pub code_offset: usize,
    /// Length of the protected x64 code bytes.
    pub code_len: usize,
    /// Offset of `VM_END_MARKER` within the section bytes.
    pub end_offset: usize,
    /// Total bytes from start of `VM_START_MARKER` to end of `VM_END_MARKER`.
    pub total_len: usize,
    /// RVA of `VM_START_MARKER` (where the VM entry trampoline will be written).
    pub start_rva: u32,
    /// RVA of the protected x64 code.
    pub code_rva: u32,
    /// RVA immediately after `VM_END_MARKER` (where the VM resumes native execution).
    pub resume_rva: u32,
}

/// Finds all non-overlapping `VM_START_MARKER` .. `VM_END_MARKER` pairs in `section_data`.
pub fn scan_section_for_vm_regions(
    section_index: usize,
    section_rva: u32,
    section_data: &[u8],
) -> Vec<VmRegion> {
    let mut regions = Vec::new();
    let mut cursor = 0usize;

    while cursor + VM_START_MARKER.len() <= section_data.len() {
        let Some(rel_start) = find_subslice(&section_data[cursor..], &VM_START_MARKER) else {
            break;
        };
        let start_offset = cursor + rel_start;
        let code_offset = start_offset + VM_START_MARKER.len();

        let Some(rel_end) = find_subslice(&section_data[code_offset..], &VM_END_MARKER) else {
            break;
        };
        let end_offset = code_offset + rel_end;
        let code_len = end_offset - code_offset;
        let total_len = (end_offset + VM_END_MARKER.len()) - start_offset;

        regions.push(VmRegion {
            section_index,
            start_offset,
            code_offset,
            code_len,
            end_offset,
            total_len,
            start_rva: section_rva + start_offset as u32,
            code_rva: section_rva + code_offset as u32,
            resume_rva: section_rva + (end_offset + VM_END_MARKER.len()) as u32,
        });

        cursor = end_offset + VM_END_MARKER.len();
    }

    regions
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
