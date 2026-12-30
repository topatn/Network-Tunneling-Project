//! Build script for `gtt-desktop`: embeds the multi-resolution GTT tunnel emblem icon
//! (`RT_GROUP_ICON` + `RT_ICON` at 16/32/48/64 px) and `gtt-desktop.exe.manifest` (`RT_MANIFEST`,
//! `asInvoker` + `PerMonitorV2` DPI awareness) directly into the Windows `gtt-desktop.exe` PE
//! `.rsrc` section with zero external build tools or crates.

use std::env;
use std::fs;
use std::path::PathBuf;

const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const RT_MANIFEST: u32 = 24;
const LANG_EN_US: u32 = 0x0409;

type ResourceItem = (u32, Vec<u8>);
type ResourceGroup = (u32, Vec<ResourceItem>);

fn main() {
    println!("cargo:rerun-if-changed=gtt-desktop.exe.manifest");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let Ok(out_dir) = env::var("OUT_DIR") else {
        return;
    };
    let manifest_bytes = fs::read("gtt-desktop.exe.manifest").unwrap_or_default();

    let sizes: [u32; 4] = [16, 32, 48, 64];
    let mut icon_dibs: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for (idx, &sz) in sizes.iter().enumerate() {
        icon_dibs.push(((idx as u32) + 1, render_icon_dib(sz)));
    }
    let group_icon = build_group_icon(&sizes, &icon_dibs);

    let mut resources: Vec<ResourceGroup> =
        vec![(RT_ICON, icon_dibs), (RT_GROUP_ICON, vec![(1, group_icon)])];
    if !manifest_bytes.is_empty() {
        resources.push((RT_MANIFEST, vec![(1, manifest_bytes)]));
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".to_owned());
    let coff = build_rsrc_coff(&target_arch, &resources);
    let obj_path = PathBuf::from(out_dir).join("gtt_resources.o");
    if fs::write(&obj_path, coff).is_ok() {
        println!(
            "cargo:rustc-link-arg-bin=gtt-desktop={}",
            obj_path.display()
        );
    }
}

/// Render an anti-aliased GTT tunnel emblem as a 32-bit BGRA Windows `BITMAPINFOHEADER` DIB
/// (bottom-up pixel rows + zeroed 1-bit AND mask) suitable for `RT_ICON`.
fn render_icon_dib(size: u32) -> Vec<u8> {
    let s = size as usize;
    let half = (size as f32) * 0.5;
    let scale = (size as f32) / 64.0;
    let tile_half = half - 3.0 * scale;
    let corner_r = 12.0 * scale;

    // 40-byte BITMAPINFOHEADER + BGRA pixels + 4-byte-aligned 1-bit AND mask
    let mask_row_bytes = (size.div_ceil(32) * 4) as usize;
    let pixel_bytes = s * s * 4;
    let mask_bytes = mask_row_bytes * s;
    let mut dib = Vec::with_capacity(40 + pixel_bytes + mask_bytes);

    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    dib.extend_from_slice(&((pixel_bytes + mask_bytes) as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // Bottom-up BGRA scanlines
    for row in (0..s).rev() {
        for col in 0..s {
            let px = col as f32 + 0.5;
            let py = row as f32 + 0.5;
            let qx = (px - half).abs() - (tile_half - corner_r);
            let qy = (py - half).abs() - (tile_half - corner_r);
            let sdf_tile = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - corner_r;
            let tile_alpha = (0.5 - sdf_tile).clamp(0.0, 1.0);
            if tile_alpha <= 0.0 {
                dib.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }

            let t = py / (size as f32);
            let bg_r = 24.0 + t * 14.0;
            let bg_g = 32.0 + t * 18.0;
            let bg_b = 52.0 + t * 24.0;

            let dx = px - half;
            let arch_cy = 34.0 * scale;
            let dy = py - arch_cy;
            let radial = dx.hypot(dy);
            let leg_bottom = 50.0 * scale;

            let dist_arch = |rad: f32, half_w: f32| -> f32 {
                let d_arc = if py <= arch_cy {
                    (radial - rad).abs()
                } else if py <= leg_bottom {
                    (dx.abs() - rad).abs()
                } else {
                    (dx.abs() - rad).hypot(py - leg_bottom)
                };
                (half_w - d_arc + 0.6).clamp(0.0, 1.0)
            };

            let outer_cov = dist_arch(18.0 * scale, (2.8 * scale).max(0.9));
            let inner_cov = dist_arch(10.5 * scale, (2.4 * scale).max(0.8));
            let dot_cov =
                ((4.2 * scale).max(1.2) - dx.hypot(py - 43.0 * scale) + 0.6).clamp(0.0, 1.0);
            let rim_cov = (1.2 - (sdf_tile + 1.0).abs()).clamp(0.0, 1.0) * 0.35;

            let mut r = bg_r;
            let mut g = bg_g;
            let mut b = bg_b;

            r += (138.0 - r) * rim_cov;
            g += (176.0 - g) * rim_cov;
            b += (255.0 - b) * rim_cov;

            let arch_cov = outer_cov.max(inner_cov);
            r += (138.0 - r) * arch_cov;
            g += (176.0 - g) * arch_cov;
            b += (255.0 - b) * arch_cov;

            r += (102.0 - r) * dot_cov;
            g += (209.0 - g) * dot_cov;
            b += (140.0 - b) * dot_cov;

            let a = (tile_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            dib.push(b.round().clamp(0.0, 255.0) as u8);
            dib.push(g.round().clamp(0.0, 255.0) as u8);
            dib.push(r.round().clamp(0.0, 255.0) as u8);
            dib.push(a);
        }
    }

    // AND mask (all 0 since 32-bit alpha channel carries transparency)
    dib.resize(40 + pixel_bytes + mask_bytes, 0u8);
    dib
}

/// Build the `GRPICONDIR` structure for `RT_GROUP_ICON`.
fn build_group_icon(sizes: &[u32], dibs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + sizes.len() * 14);
    out.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // idType (1 = ICO)
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes()); // idCount
    for (&sz, (id, dib)) in sizes.iter().zip(dibs.iter()) {
        let dim = if sz >= 256 { 0u8 } else { sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0u8); // bColorCount
        out.push(0u8); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes()); // dwBytesInRes
        out.extend_from_slice(&(*id as u16).to_le_bytes()); // nID
    }
    out
}

/// Serialize a valid 3-level Windows `.rsrc` COFF object (`.o`) with `ADDR32NB` relocations.
fn build_rsrc_coff(target_arch: &str, types: &[ResourceGroup]) -> Vec<u8> {
    let (machine, reloc_type): (u16, u16) = match target_arch {
        "aarch64" => (0xAA64, 0x0002), // IMAGE_REL_ARM64_ADDR32NB
        "x86" => (0x014C, 0x0007),     // IMAGE_REL_I386_DIR32NB
        _ => (0x8664, 0x0003),         // IMAGE_REL_AMD64_ADDR32NB
    };

    // Layout inside `.rsrc`:
    // 1. Root directory (type level)
    // 2. Per-type name/ID directories
    // 3. Per-item language directories
    // 4. Per-item IMAGE_RESOURCE_DATA_ENTRY (16 bytes each)
    // 5. Raw resource payload bytes (4-byte aligned)
    let type_count = types.len();
    let item_count: usize = types.iter().map(|(_, items)| items.len()).sum();

    let root_size = 16 + type_count * 8;
    let mut name_dir_offsets = Vec::with_capacity(type_count);
    let mut cursor = root_size;
    for (_, items) in types {
        name_dir_offsets.push(cursor);
        cursor += 16 + items.len() * 8;
    }

    let mut lang_dir_offsets = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        lang_dir_offsets.push(cursor);
        cursor += 16 + 8; // 1 language entry (en-US)
    }

    let data_entries_start = cursor;
    let mut data_entry_offsets = Vec::with_capacity(item_count);
    for i in 0..item_count {
        data_entry_offsets.push(data_entries_start + i * 16);
    }
    cursor = data_entries_start + item_count * 16;

    // Align payloads to 4 bytes
    let mut payload_offsets = Vec::with_capacity(item_count);
    for (_, items) in types {
        for (_, data) in items {
            while !cursor.is_multiple_of(4) {
                cursor += 1;
            }
            payload_offsets.push(cursor);
            cursor += data.len();
        }
    }
    while !cursor.is_multiple_of(4) {
        cursor += 1;
    }

    let mut rsrc = Vec::with_capacity(cursor);

    // 1. Root directory
    write_dir_header(&mut rsrc, type_count as u16);
    for (idx, (type_id, _)) in types.iter().enumerate() {
        rsrc.extend_from_slice(&type_id.to_le_bytes());
        let off = (name_dir_offsets.get(idx).copied().unwrap_or(0) as u32) | 0x8000_0000;
        rsrc.extend_from_slice(&off.to_le_bytes());
    }

    // 2. Per-type directories
    let mut flat_idx = 0usize;
    for (_, items) in types {
        write_dir_header(&mut rsrc, items.len() as u16);
        for (item_id, _) in items {
            rsrc.extend_from_slice(&item_id.to_le_bytes());
            let off = (lang_dir_offsets.get(flat_idx).copied().unwrap_or(0) as u32) | 0x8000_0000;
            rsrc.extend_from_slice(&off.to_le_bytes());
            flat_idx += 1;
        }
    }

    // 3. Per-item language directories
    for i in 0..item_count {
        write_dir_header(&mut rsrc, 1);
        rsrc.extend_from_slice(&LANG_EN_US.to_le_bytes());
        let entry_off = data_entry_offsets.get(i).copied().unwrap_or(0) as u32;
        rsrc.extend_from_slice(&entry_off.to_le_bytes());
    }

    // 4. Data entries + collect relocations
    let mut relocs: Vec<u32> = Vec::with_capacity(item_count);
    let mut flat_idx = 0usize;
    for (_, items) in types {
        for (_, data) in items {
            let reloc_va = rsrc.len() as u32;
            relocs.push(reloc_va);
            let p_off = payload_offsets.get(flat_idx).copied().unwrap_or(0) as u32;
            rsrc.extend_from_slice(&p_off.to_le_bytes()); // OffsetToData (relocated to RVA)
            rsrc.extend_from_slice(&(data.len() as u32).to_le_bytes()); // Size
            rsrc.extend_from_slice(&0u32.to_le_bytes()); // CodePage
            rsrc.extend_from_slice(&0u32.to_le_bytes()); // Reserved
            flat_idx += 1;
        }
    }

    // 5. Raw payloads
    for (_, items) in types {
        for (_, data) in items {
            while !rsrc.len().is_multiple_of(4) {
                rsrc.push(0);
            }
            rsrc.extend_from_slice(data);
        }
    }
    while !rsrc.len().is_multiple_of(4) {
        rsrc.push(0);
    }

    // Assemble COFF object
    let raw_data_ptr: u32 = 20 + 40;
    let reloc_ptr: u32 = raw_data_ptr + rsrc.len() as u32;
    let symtab_ptr: u32 = reloc_ptr + (relocs.len() as u32) * 10;

    let mut coff = Vec::with_capacity(symtab_ptr as usize + 18 + 4);

    // IMAGE_FILE_HEADER (20 bytes)
    coff.extend_from_slice(&machine.to_le_bytes());
    coff.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    coff.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    coff.extend_from_slice(&symtab_ptr.to_le_bytes());
    coff.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    coff.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    coff.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // IMAGE_SECTION_HEADER (40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    coff.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    coff.extend_from_slice(&raw_data_ptr.to_le_bytes()); // PointerToRawData
    coff.extend_from_slice(&reloc_ptr.to_le_bytes()); // PointerToRelocations
    coff.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    coff.extend_from_slice(&(relocs.len() as u16).to_le_bytes()); // NumberOfRelocations
    coff.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    coff.extend_from_slice(&0x4000_0040u32.to_le_bytes()); // INITIALIZED_DATA | MEM_READ

    // Section data
    coff.extend_from_slice(&rsrc);

    // Relocations (10 bytes each)
    for va in relocs {
        coff.extend_from_slice(&va.to_le_bytes()); // VirtualAddress
        coff.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex (0 = .rsrc)
        coff.extend_from_slice(&reloc_type.to_le_bytes());
    }

    // Symbol table: 1 symbol for `.rsrc` (18 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // Value
    coff.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber (1-based)
    coff.extend_from_slice(&0u16.to_le_bytes()); // Type
    coff.push(3u8); // IMAGE_SYM_CLASS_STATIC
    coff.push(0u8); // NumberOfAuxSymbols

    // Empty string table (4-byte size = 4)
    coff.extend_from_slice(&4u32.to_le_bytes());

    coff
}

fn write_dir_header(buf: &mut Vec<u8>, id_entries: u16) {
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&id_entries.to_le_bytes()); // NumberOfIdEntries
}
