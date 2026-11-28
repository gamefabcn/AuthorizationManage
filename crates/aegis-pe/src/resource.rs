//! Selective `.rsrc` resource preservation for Windows Icons, VersionInfo, and Manifests.

use crate::types::*;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_VERSION: u32 = 16;
const RT_MANIFEST: u32 = 24;

struct PreservedLeaf {
    type_id: u32,
    name_id: u32,
    lang_id: u32,
    code_page: u32,
    data: Vec<u8>,
}

fn should_preserve_type(type_id: u32) -> bool {
    matches!(type_id, RT_ICON | RT_GROUP_ICON | RT_VERSION | RT_MANIFEST)
}

/// Extracts Windows system-required resources (Icon, GroupIcon, Version, Manifest) from the
/// original `.rsrc` directory and rebuilds a compact plaintext `.rsrc` blob targeted at `new_rsrc_rva`.
pub fn rebuild_preserved_resources(pe: &Pe64File, new_rsrc_rva: u32) -> Option<Vec<u8>> {
    let dir = pe.data_directories[DIR_RESOURCE];
    if dir.virtual_address == 0 || dir.size == 0 {
        return None;
    }
    let (sec_idx, rsrc_off_in_sec) = pe.rva_to_section_offset(dir.virtual_address)?;
    let sec_data = &pe.sections[sec_idx].data;
    if rsrc_off_in_sec + 16 > sec_data.len() {
        return None;
    }
    let rsrc_blob = &sec_data[rsrc_off_in_sec..];

    let mut leaves = Vec::new();
    collect_type_level(pe, rsrc_blob, &mut leaves);
    if leaves.is_empty() {
        return None;
    }

    Some(serialize_rsrc_tree(&leaves, new_rsrc_rva))
}

fn parse_dir_entries(blob: &[u8], offset: usize) -> Vec<(u32, u32)> {
    if offset + 16 > blob.len() {
        return Vec::new();
    }
    let num_named = read_u16_le(blob, offset + 12).unwrap_or(0) as usize;
    let num_id = read_u16_le(blob, offset + 14).unwrap_or(0) as usize;
    let total = num_named + num_id;
    let mut entries = Vec::new();
    for i in 0..total {
        let e_off = offset + 16 + i * 8;
        if e_off + 8 > blob.len() {
            break;
        }
        let id = read_u32_le(blob, e_off).unwrap();
        let val = read_u32_le(blob, e_off + 4).unwrap();
        entries.push((id, val));
    }
    entries
}

fn collect_type_level(pe: &Pe64File, blob: &[u8], out: &mut Vec<PreservedLeaf>) {
    for (type_id, val) in parse_dir_entries(blob, 0) {
        if (type_id & 0x8000_0000) != 0 || !should_preserve_type(type_id) {
            continue;
        }
        if (val & 0x8000_0000) == 0 {
            continue;
        }
        let name_dir_off = (val & 0x7FFF_FFFF) as usize;
        for (name_id, nval) in parse_dir_entries(blob, name_dir_off) {
            if (name_id & 0x8000_0000) != 0 || (nval & 0x8000_0000) == 0 {
                continue;
            }
            let lang_dir_off = (nval & 0x7FFF_FFFF) as usize;
            for (lang_id, lval) in parse_dir_entries(blob, lang_dir_off) {
                if (lang_id & 0x8000_0000) != 0 || (lval & 0x8000_0000) != 0 {
                    continue;
                }
                let data_entry_off = lval as usize;
                if data_entry_off + 16 > blob.len() {
                    continue;
                }
                let data_rva = read_u32_le(blob, data_entry_off).unwrap();
                let data_size = read_u32_le(blob, data_entry_off + 4).unwrap() as usize;
                let code_page = read_u32_le(blob, data_entry_off + 8).unwrap();
                if let Some(bytes) = pe.read_slice_at_rva(data_rva, data_size) {
                    out.push(PreservedLeaf {
                        type_id,
                        name_id,
                        lang_id,
                        code_page,
                        data: bytes.to_vec(),
                    });
                }
            }
        }
    }
}

fn serialize_rsrc_tree(leaves: &[PreservedLeaf], base_rva: u32) -> Vec<u8> {
    use std::collections::BTreeMap;

    // Group: type_id -> name_id -> lang_id -> &PreservedLeaf
    let mut tree: BTreeMap<u32, BTreeMap<u32, BTreeMap<u32, &PreservedLeaf>>> = BTreeMap::new();
    for leaf in leaves {
        tree.entry(leaf.type_id)
            .or_default()
            .entry(leaf.name_id)
            .or_default()
            .insert(leaf.lang_id, leaf);
    }

    let mut buf = Vec::new();
    let push_dir_header = |buf: &mut Vec<u8>, id_count: u16| {
        buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
        buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
        buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
        buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
        buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
        buf.extend_from_slice(&id_count.to_le_bytes()); // NumberOfIdEntries
    };

    // Level 1: Type directory
    push_dir_header(&mut buf, tree.len() as u16);
    let mut type_entry_positions = Vec::new();
    for &type_id in tree.keys() {
        buf.extend_from_slice(&type_id.to_le_bytes());
        type_entry_positions.push((type_id, buf.len()));
        buf.extend_from_slice(&0u32.to_le_bytes()); // placeholder offset
    }

    // Level 2: Name directories
    let mut name_entry_positions = Vec::new();
    for (type_id, pos) in type_entry_positions {
        let dir_off = buf.len() as u32 | 0x8000_0000;
        write_u32_le(&mut buf, pos, dir_off);
        let names = &tree[&type_id];
        push_dir_header(&mut buf, names.len() as u16);
        for &name_id in names.keys() {
            buf.extend_from_slice(&name_id.to_le_bytes());
            name_entry_positions.push((type_id, name_id, buf.len()));
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    // Level 3: Lang directories
    let mut leaf_entry_positions = Vec::new();
    for (type_id, name_id, pos) in name_entry_positions {
        let dir_off = buf.len() as u32 | 0x8000_0000;
        write_u32_le(&mut buf, pos, dir_off);
        let langs = &tree[&type_id][&name_id];
        push_dir_header(&mut buf, langs.len() as u16);
        for (&lang_id, &leaf) in langs {
            buf.extend_from_slice(&lang_id.to_le_bytes());
            leaf_entry_positions.push((leaf, buf.len()));
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
    }

    // Level 4: IMAGE_RESOURCE_DATA_ENTRY structs
    let mut data_rva_positions = Vec::new();
    for (leaf, pos) in leaf_entry_positions {
        let entry_off = buf.len() as u32;
        write_u32_le(&mut buf, pos, entry_off);
        data_rva_positions.push((leaf, buf.len()));
        buf.extend_from_slice(&0u32.to_le_bytes()); // OffsetToData (RVA)
        buf.extend_from_slice(&(leaf.data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&leaf.code_page.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    }

    // Raw resource payload bytes (4-byte aligned)
    for (leaf, pos) in data_rva_positions {
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        let rva = base_rva + buf.len() as u32;
        write_u32_le(&mut buf, pos, rva);
        buf.extend_from_slice(&leaf.data);
    }

    buf
}
