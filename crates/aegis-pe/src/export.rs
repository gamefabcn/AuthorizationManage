//! Relocates a DLL's Export Directory into a plaintext section so Windows Loader can resolve
//! static and dynamic imports before/after `DllMain` unpacks the code sections.

use crate::types::*;

/// Rebuilds `IMAGE_EXPORT_DIRECTORY` and its tables/strings at `new_export_rva`.
/// Regular function RVAs remain pointing to their original virtual addresses in `.text`
/// (which are unpacked before any export is invoked), while forwarder strings are copied
/// and redirected to `new_export_rva`.
pub fn relocate_export_directory(pe: &Pe64File, new_export_rva: u32) -> Option<Vec<u8>> {
    let dir = pe.data_directories[DIR_EXPORT];
    if dir.virtual_address == 0 || dir.size < 40 {
        return None;
    }
    let header = pe.read_slice_at_rva(dir.virtual_address, 40)?;
    let characteristics = read_u32_le(header, 0)?;
    let time_date_stamp = read_u32_le(header, 4)?;
    let major_version = read_u16_le(header, 8)?;
    let minor_version = read_u16_le(header, 10)?;
    let orig_name_rva = read_u32_le(header, 12)?;
    let base = read_u32_le(header, 16)?;
    let number_of_functions = read_u32_le(header, 20)? as usize;
    let number_of_names = read_u32_le(header, 24)? as usize;
    let addr_of_funcs_rva = read_u32_le(header, 28)?;
    let addr_of_names_rva = read_u32_le(header, 32)?;
    let addr_of_ords_rva = read_u32_le(header, 36)?;

    let dll_name = pe.read_cstr_at_rva(orig_name_rva).unwrap_or_else(|| b"aegis.dll\0".to_vec());

    let mut funcs = Vec::with_capacity(number_of_functions);
    if number_of_functions > 0 {
        let raw_funcs = pe.read_slice_at_rva(addr_of_funcs_rva, number_of_functions * 4)?;
        for i in 0..number_of_functions {
            funcs.push(read_u32_le(raw_funcs, i * 4)?);
        }
    }

    let mut names = Vec::with_capacity(number_of_names);
    let mut ords = Vec::with_capacity(number_of_names);
    if number_of_names > 0 {
        let raw_names = pe.read_slice_at_rva(addr_of_names_rva, number_of_names * 4)?;
        let raw_ords = pe.read_slice_at_rva(addr_of_ords_rva, number_of_names * 2)?;
        for i in 0..number_of_names {
            let name_rva = read_u32_le(raw_names, i * 4)?;
            let name_bytes = pe.read_cstr_at_rva(name_rva).unwrap_or_else(|| b"\0".to_vec());
            names.push(name_bytes);
            ords.push(read_u16_le(raw_ords, i * 2)?);
        }
    }

    let orig_dir_start = dir.virtual_address;
    let orig_dir_end = dir.virtual_address.saturating_add(dir.size);

    let mut out = vec![0u8; 40];

    // 1. AddressOfFunctions table
    let new_funcs_rva = new_export_rva + out.len() as u32;
    let funcs_table_pos = out.len();
    for &f in &funcs {
        out.extend_from_slice(&f.to_le_bytes());
    }

    // 2. AddressOfNames table (placeholders, patched below)
    let new_names_rva = new_export_rva + out.len() as u32;
    let names_table_pos = out.len();
    for _ in 0..number_of_names {
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    // 3. AddressOfNameOrdinals table
    let new_ords_rva = new_export_rva + out.len() as u32;
    for &o in &ords {
        out.extend_from_slice(&o.to_le_bytes());
    }

    // 4. DLL Name string
    let new_dll_name_rva = new_export_rva + out.len() as u32;
    out.extend_from_slice(&dll_name);

    // 5. Exported function name strings
    for (i, name_bytes) in names.iter().enumerate() {
        let rva = new_export_rva + out.len() as u32;
        write_u32_le(&mut out, names_table_pos + i * 4, rva);
        out.extend_from_slice(name_bytes);
    }

    // 6. Forwarder strings (RVAs that pointed inside original export directory)
    for (i, &f_rva) in funcs.iter().enumerate() {
        if f_rva >= orig_dir_start && f_rva < orig_dir_end {
            if let Some(fwd_str) = pe.read_cstr_at_rva(f_rva) {
                let new_fwd_rva = new_export_rva + out.len() as u32;
                write_u32_le(&mut out, funcs_table_pos + i * 4, new_fwd_rva);
                out.extend_from_slice(&fwd_str);
            }
        }
    }

    // Fill 40-byte IMAGE_EXPORT_DIRECTORY header
    write_u32_le(&mut out, 0, characteristics);
    write_u32_le(&mut out, 4, time_date_stamp);
    write_u16_le(&mut out, 8, major_version);
    write_u16_le(&mut out, 10, minor_version);
    write_u32_le(&mut out, 12, new_dll_name_rva);
    write_u32_le(&mut out, 16, base);
    write_u32_le(&mut out, 20, number_of_functions as u32);
    write_u32_le(&mut out, 24, number_of_names as u32);
    write_u32_le(&mut out, 28, new_funcs_rva);
    write_u32_le(&mut out, 32, new_names_rva);
    write_u32_le(&mut out, 36, new_ords_rva);

    Some(out)
}
