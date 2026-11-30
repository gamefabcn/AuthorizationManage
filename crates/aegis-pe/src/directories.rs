//! Deep PE32+ (x64) data directory decoders:
//! Imports, Exports, Base Relocations, x64 Exceptions (.pdata), TLS Callbacks,
//! LoadConfig64, Delay Imports, and per-section Shannon entropy.

use crate::types::*;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct ImportFunction {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub hint: Option<u16>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportDll {
    pub dll_name: String,
    pub functions: Vec<ImportFunction>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportSymbol {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportSummary {
    pub dll_name: String,
    pub ordinal_base: u32,
    pub function_count: usize,
    pub named_count: usize,
    pub symbols: Vec<ExportSymbol>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RelocSummary {
    pub block_count: usize,
    pub total_entries: usize,
    pub dir64_count: usize,
    pub highlow_count: usize,
    pub padding_count: usize,
    pub other_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExceptionSummary {
    pub runtime_function_count: usize,
    pub first_begin_rva: Option<u32>,
    pub last_end_rva: Option<u32>,
    pub is_sorted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TlsSummary {
    pub raw_data_start_va: u64,
    pub raw_data_end_va: u64,
    pub address_of_index_va: u64,
    pub address_of_callbacks_va: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
    pub callback_vas: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadConfigSummary {
    pub struct_size: u32,
    pub security_cookie_va: u64,
    pub guard_cf_check_va: u64,
    pub guard_cf_function_table_va: u64,
    pub guard_cf_function_count: u64,
    pub guard_flags: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct DelayImportDll {
    pub dll_name: String,
    pub attributes: u32,
}

/// Computes Shannon entropy in bits/byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

pub fn parse_imports(pe: &Pe64File) -> Vec<ImportDll> {
    let dir = pe.data_directories[DIR_IMPORT];
    if dir.virtual_address == 0 {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut desc_rva = dir.virtual_address;
    // Safety bound against malformed loops
    for _ in 0..512 {
        let Some(desc) = pe.read_slice_at_rva(desc_rva, 20) else {
            break;
        };
        let orig_first_thunk = read_u32_le(desc, 0).unwrap();
        let name_rva = read_u32_le(desc, 12).unwrap();
        let first_thunk = read_u32_le(desc, 16).unwrap();
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }

        let dll_name = pe
            .read_cstr_at_rva(name_rva)
            .map(|b| cstr_to_string(&b))
            .unwrap_or_else(|| "<invalid>".to_owned());

        let thunk_base = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };

        let mut functions = Vec::new();
        if thunk_base != 0 {
            let mut cur = thunk_base;
            for _ in 0..8192 {
                let Some(raw_thunk) = pe.read_slice_at_rva(cur, 8) else {
                    break;
                };
                let entry = read_u64_le(raw_thunk, 0).unwrap();
                if entry == 0 {
                    break;
                }
                const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;
                if (entry & IMAGE_ORDINAL_FLAG64) != 0 {
                    functions.push(ImportFunction {
                        name: None,
                        ordinal: Some((entry & 0xFFFF) as u16),
                        hint: None,
                    });
                } else {
                    let ibn_rva = entry as u32;
                    let hint = pe
                        .read_slice_at_rva(ibn_rva, 2)
                        .and_then(|s| read_u16_le(s, 0));
                    let name = pe
                        .read_cstr_at_rva(ibn_rva.saturating_add(2))
                        .map(|b| cstr_to_string(&b));
                    functions.push(ImportFunction {
                        name,
                        ordinal: None,
                        hint,
                    });
                }
                cur = cur.saturating_add(8);
            }
        }

        result.push(ImportDll {
            dll_name,
            functions,
        });
        desc_rva = desc_rva.saturating_add(20);
    }

    result
}

pub fn parse_exports(pe: &Pe64File) -> Option<ExportSummary> {
    let dir = pe.data_directories[DIR_EXPORT];
    if dir.virtual_address == 0 || dir.size < 40 {
        return None;
    }
    let header = pe.read_slice_at_rva(dir.virtual_address, 40)?;
    let name_rva = read_u32_le(header, 12)?;
    let ordinal_base = read_u32_le(header, 16)?;
    let num_funcs = read_u32_le(header, 20)? as usize;
    let num_names = read_u32_le(header, 24)? as usize;
    let funcs_rva = read_u32_le(header, 28)?;
    let names_rva = read_u32_le(header, 32)?;
    let ords_rva = read_u32_le(header, 36)?;

    let dll_name = pe
        .read_cstr_at_rva(name_rva)
        .map(|b| cstr_to_string(&b))
        .unwrap_or_default();

    let mut name_by_index = vec![None; num_funcs];
    if num_names > 0 {
        if let (Some(raw_names), Some(raw_ords)) = (
            pe.read_slice_at_rva(names_rva, num_names * 4),
            pe.read_slice_at_rva(ords_rva, num_names * 2),
        ) {
            for i in 0..num_names {
                let fn_name_rva = read_u32_le(raw_names, i * 4).unwrap();
                let ord_idx = read_u16_le(raw_ords, i * 2).unwrap() as usize;
                if ord_idx < num_funcs {
                    name_by_index[ord_idx] = pe
                        .read_cstr_at_rva(fn_name_rva)
                        .map(|b| cstr_to_string(&b));
                }
            }
        }
    }

    let dir_start = dir.virtual_address;
    let dir_end = dir.virtual_address.saturating_add(dir.size);
    let mut symbols = Vec::with_capacity(num_funcs);
    if num_funcs > 0 {
        if let Some(raw_funcs) = pe.read_slice_at_rva(funcs_rva, num_funcs * 4) {
            for i in 0..num_funcs {
                let rva = read_u32_le(raw_funcs, i * 4).unwrap();
                if rva == 0 && name_by_index[i].is_none() {
                    continue;
                }
                let forwarder = if rva >= dir_start && rva < dir_end {
                    pe.read_cstr_at_rva(rva).map(|b| cstr_to_string(&b))
                } else {
                    None
                };
                symbols.push(ExportSymbol {
                    ordinal: ordinal_base + i as u32,
                    name: name_by_index[i].clone(),
                    rva,
                    forwarder,
                });
            }
        }
    }

    Some(ExportSummary {
        dll_name,
        ordinal_base,
        function_count: num_funcs,
        named_count: num_names,
        symbols,
    })
}

pub fn parse_relocations(pe: &Pe64File) -> Option<RelocSummary> {
    let dir = pe.data_directories[DIR_BASERELOC];
    if dir.virtual_address == 0 || dir.size < 8 {
        return None;
    }
    let blob = pe.read_slice_at_rva(dir.virtual_address, dir.size as usize)?;
    let mut off = 0usize;
    let mut block_count = 0usize;
    let mut total_entries = 0usize;
    let mut dir64_count = 0usize;
    let mut highlow_count = 0usize;
    let mut padding_count = 0usize;
    let mut other_count = 0usize;

    while off + 8 <= blob.len() {
        let block_size = read_u32_le(blob, off + 4).unwrap() as usize;
        if block_size < 8 || off + block_size > blob.len() {
            break;
        }
        block_count += 1;
        let entry_count = (block_size - 8) / 2;
        for i in 0..entry_count {
            let entry = read_u16_le(blob, off + 8 + i * 2).unwrap();
            let reloc_type = entry >> 12;
            total_entries += 1;
            match reloc_type {
                0 => padding_count += 1,
                3 => highlow_count += 1,
                10 => dir64_count += 1,
                _ => other_count += 1,
            }
        }
        off += block_size;
    }

    Some(RelocSummary {
        block_count,
        total_entries,
        dir64_count,
        highlow_count,
        padding_count,
        other_count,
    })
}

pub fn parse_exceptions(pe: &Pe64File) -> Option<ExceptionSummary> {
    let dir = pe.data_directories[DIR_EXCEPTION];
    if dir.virtual_address == 0 || dir.size < 12 {
        return None;
    }
    let count = (dir.size as usize) / 12;
    let blob = pe.read_slice_at_rva(dir.virtual_address, count * 12)?;

    let mut first_begin = None;
    let mut last_end = None;
    let mut prev_begin = 0u32;
    let mut is_sorted = true;
    let mut valid_count = 0usize;

    for i in 0..count {
        let off = i * 12;
        let begin = read_u32_le(blob, off).unwrap();
        let end = read_u32_le(blob, off + 4).unwrap();
        if begin == 0 && end == 0 {
            continue;
        }
        if first_begin.is_none() {
            first_begin = Some(begin);
        }
        if valid_count > 0 && begin < prev_begin {
            is_sorted = false;
        }
        prev_begin = begin;
        last_end = Some(end);
        valid_count += 1;
    }

    Some(ExceptionSummary {
        runtime_function_count: valid_count,
        first_begin_rva: first_begin,
        last_end_rva: last_end,
        is_sorted,
    })
}

pub fn parse_tls(pe: &Pe64File) -> Option<TlsSummary> {
    let dir = pe.data_directories[DIR_TLS];
    if dir.virtual_address == 0 {
        return None;
    }
    let raw = pe.read_slice_at_rva(dir.virtual_address, 40)?;
    let raw_data_start_va = read_u64_le(raw, 0)?;
    let raw_data_end_va = read_u64_le(raw, 8)?;
    let address_of_index_va = read_u64_le(raw, 16)?;
    let address_of_callbacks_va = read_u64_le(raw, 24)?;
    let size_of_zero_fill = read_u32_le(raw, 32)?;
    let characteristics = read_u32_le(raw, 36)?;

    let mut callback_vas = Vec::new();
    if address_of_callbacks_va >= pe.image_base {
        let mut cb_rva = (address_of_callbacks_va - pe.image_base) as u32;
        for _ in 0..64 {
            let Some(slot) = pe.read_slice_at_rva(cb_rva, 8) else {
                break;
            };
            let va = read_u64_le(slot, 0).unwrap();
            if va == 0 {
                break;
            }
            callback_vas.push(va);
            cb_rva = cb_rva.saturating_add(8);
        }
    }

    Some(TlsSummary {
        raw_data_start_va,
        raw_data_end_va,
        address_of_index_va,
        address_of_callbacks_va,
        size_of_zero_fill,
        characteristics,
        callback_vas,
    })
}

pub fn parse_load_config(pe: &Pe64File) -> Option<LoadConfigSummary> {
    let dir = pe.data_directories[DIR_LOAD_CONFIG];
    if dir.virtual_address == 0 {
        return None;
    }
    let header = pe.read_slice_at_rva(dir.virtual_address, 4)?;
    let struct_size = read_u32_le(header, 0)?;
    let readable = pe.read_slice_at_rva(dir.virtual_address, (struct_size as usize).min(160))?;

    let get_u64 = |off: usize| -> u64 {
        if off + 8 <= readable.len() {
            read_u64_le(readable, off).unwrap_or(0)
        } else {
            0
        }
    };
    let get_u32 = |off: usize| -> u32 {
        if off + 4 <= readable.len() {
            read_u32_le(readable, off).unwrap_or(0)
        } else {
            0
        }
    };

    Some(LoadConfigSummary {
        struct_size,
        security_cookie_va: get_u64(88),
        guard_cf_check_va: get_u64(112),
        guard_cf_function_table_va: get_u64(128),
        guard_cf_function_count: get_u64(136),
        guard_flags: get_u32(144),
    })
}

pub fn parse_delay_imports(pe: &Pe64File) -> Vec<DelayImportDll> {
    let dir = pe.data_directories[DIR_DELAY_IMPORT];
    if dir.virtual_address == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut rva = dir.virtual_address;
    for _ in 0..256 {
        let Some(desc) = pe.read_slice_at_rva(rva, 32) else {
            break;
        };
        let attrs = read_u32_le(desc, 0).unwrap();
        let name_rva = read_u32_le(desc, 4).unwrap();
        if attrs == 0 && name_rva == 0 {
            break;
        }
        let dll_name = pe
            .read_cstr_at_rva(name_rva)
            .map(|b| cstr_to_string(&b))
            .unwrap_or_else(|| "<invalid>".to_owned());
        out.push(DelayImportDll {
            dll_name,
            attributes: attrs,
        });
        rva = rva.saturating_add(32);
    }
    out
}

fn cstr_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
