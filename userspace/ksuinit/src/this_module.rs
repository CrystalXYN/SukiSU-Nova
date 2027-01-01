//! Rebuild `.gnu.linkonce.this_module` to match the running kernel's BTF layout.
//!
//! This is a Rust port of memrwctl's `rebuild_this_module()` logic.  A module
//! built against a different config can have a smaller `struct module` than the
//! target kernel.  The kernel then reads past the section or interprets fields
//! such as `target_list` at wrong offsets (commonly crashing in
//! `mod_sysfs_setup()`).  If `/sys/kernel/btf/vmlinux` is available we read the
//! target `struct module` size and the `name` / `init` / `exit` offsets, append
//! a 4K aligned replacement section, and rewrite the two relocations so the
//! kernel still gets the right init/exit function pointers.

use anyhow::{Context, Result, bail};
use goblin::elf::{Elf, section_header};
use std::fs;

const THIS_MOD_CAP: usize = 0x1000;
const BTF_MAGIC: u16 = 0xeb9f;
const MODULE_NAME_LEN: usize = 56;

const BTF_KIND_INT: u32 = 1;
const BTF_KIND_ARRAY: u32 = 3;
const BTF_KIND_STRUCT: u32 = 4;
const BTF_KIND_UNION: u32 = 5;
const BTF_KIND_ENUM: u32 = 6;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_KIND_VAR: u32 = 14;
const BTF_KIND_DATASEC: u32 = 15;
const BTF_KIND_DECL_TAG: u32 = 17;
const BTF_KIND_ENUM64: u32 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModLayout {
    size: u32,
    name_off: u32,
    init_off: u32,
    exit_off: Option<u32>,
}

struct SectionInfo {
    index: usize,
    sh_offset: usize,
    sh_size: usize,
    sh_addralign: usize,
    sh_entsize: usize,
}

struct LayoutPlan {
    section: SectionInfo,
    build: ModLayout,
    target: ModLayout,
    modname: Vec<u8>,
    reloc_sections: Vec<SectionInfo>,
    section_header_offset: usize,
    little_endian: bool,
}

fn align_up(value: usize, alignment: usize) -> Result<usize> {
    let alignment = alignment.max(1);
    if !alignment.is_power_of_two() {
        bail!("Invalid ELF alignment: {alignment}");
    }
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .context("ELF alignment overflow")
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn write_elf_word(
    buffer: &mut [u8],
    offset: usize,
    value: u64,
    little_endian: bool,
) -> Result<()> {
    let end = offset.checked_add(8).context("ELF write overflow")?;
    let destination = buffer
        .get_mut(offset..end)
        .context("ELF write outside module buffer")?;
    let bytes = if little_endian {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    destination.copy_from_slice(&bytes);
    Ok(())
}

fn btf_str<'a>(strs: &'a [u8], offset: u32) -> Option<&'a [u8]> {
    let start = offset as usize;
    let rest = strs.get(start..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    Some(&rest[..end])
}

fn parse_btf_module(btf: &[u8]) -> Option<ModLayout> {
    if btf.len() < 24 || read_u16(btf, 0)? != BTF_MAGIC {
        return None;
    }

    let hdr_len = read_u32(btf, 4)? as usize;
    let type_off = read_u32(btf, 8)? as usize;
    let type_len = read_u32(btf, 12)? as usize;
    let str_off = read_u32(btf, 16)? as usize;
    let str_len = read_u32(btf, 20)? as usize;

    let type_start = hdr_len.checked_add(type_off)?;
    let type_end = type_start.checked_add(type_len)?;
    let str_start = hdr_len.checked_add(str_off)?;
    let str_end = str_start.checked_add(str_len)?;
    if type_end > btf.len() || str_end > btf.len() {
        return None;
    }
    let types = &btf[type_start..type_end];
    let strs = &btf[str_start..str_end];

    let mut pos = 0usize;
    while pos + 12 <= types.len() {
        let name_off = read_u32(types, pos)?;
        let info = read_u32(types, pos + 4)?;
        let size = read_u32(types, pos + 8)?;
        pos += 12;

        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let skip = match kind {
            BTF_KIND_INT | BTF_KIND_VAR | BTF_KIND_DECL_TAG => Some(4usize),
            BTF_KIND_ARRAY => Some(12),
            BTF_KIND_STRUCT | BTF_KIND_UNION => vlen.checked_mul(12),
            BTF_KIND_ENUM | BTF_KIND_FUNC_PROTO => vlen.checked_mul(8),
            BTF_KIND_DATASEC | BTF_KIND_ENUM64 => vlen.checked_mul(12),
            _ => Some(0),
        }?;

        if matches!(kind, BTF_KIND_STRUCT | BTF_KIND_UNION)
            && btf_str(strs, name_off) == Some(b"module")
            && size >= 128
        {
            let mut found_name = None;
            let mut found_init = 0u32;
            let mut found_exit = 0u32;
            let mut has_exit = false;

            for index in 0..vlen {
                let member = pos.checked_add(index.checked_mul(12)?)?;
                if member + 12 > types.len() {
                    return None;
                }
                let member_name_off = read_u32(types, member)?;
                let member_offset = read_u32(types, member + 8)?;
                let Some(member_name) = btf_str(strs, member_name_off) else {
                    continue;
                };
                // With kflag set, the upper 8 bits contain the bitfield width.
                let byte_offset = (member_offset & 0x00ff_ffff) / 8;
                match member_name {
                    b"name" => found_name = Some(byte_offset),
                    b"init" => found_init = byte_offset,
                    b"exit" => {
                        found_exit = byte_offset;
                        has_exit = true;
                    }
                    _ => {}
                }
            }

            if let Some(name_off) = found_name {
                return Some(ModLayout {
                    size,
                    name_off,
                    init_off: found_init,
                    exit_off: has_exit.then_some(found_exit),
                });
            }
        }

        let next = pos.checked_add(skip)?;
        if next > types.len() {
            break;
        }
        pos = next;
    }
    None
}

fn mod_layout_valid(layout: &ModLayout) -> bool {
    if layout.size < 128 || layout.size as usize > THIS_MOD_CAP {
        return false;
    }
    if layout.name_off.checked_add(MODULE_NAME_LEN as u32).is_none()
        || layout.name_off + MODULE_NAME_LEN as u32 > layout.size
    {
        return false;
    }
    if layout.init_off.checked_add(8).is_none()
        || layout.init_off + 8 > layout.size
    {
        return false;
    }
    if let Some(exit_off) = layout.exit_off {
        if exit_off.checked_add(8).is_none() || exit_off + 8 > layout.size {
            return false;
        }
    }
    true
}

fn find_section(elf: &Elf, buffer: &[u8], name: &str) -> Result<Option<SectionInfo>> {
    for (index, section) in elf.section_headers.iter().enumerate() {
        let Some(section_name) = elf.shdr_strtab.get_at(section.sh_name) else {
            continue;
        };
        if section_name != name {
            continue;
        }
        let sh_offset =
            usize::try_from(section.sh_offset).context("section offset overflow")?;
        let sh_size = usize::try_from(section.sh_size).context("section size overflow")?;
        let end = sh_offset.checked_add(sh_size).context("section range overflow")?;
        if end > buffer.len() {
            bail!("Section {name} is outside module buffer");
        }
        return Ok(Some(SectionInfo {
            index,
            sh_offset,
            sh_size,
            sh_addralign: usize::try_from(section.sh_addralign).unwrap_or(1).max(1),
            sh_entsize: usize::try_from(section.sh_entsize).unwrap_or(0),
        }));
    }
    Ok(None)
}

fn modinfo_name(buffer: &[u8], elf: &Elf) -> Option<Vec<u8>> {
    let section = find_section(elf, buffer, ".modinfo").ok()??;
    let data = buffer.get(section.sh_offset..section.sh_offset + section.sh_size)?;
    for entry in data.split(|byte| *byte == 0) {
        if let Some(name) = entry.strip_prefix(b"name=") {
            if !name.is_empty() && name.len() < MODULE_NAME_LEN {
                return Some(name.to_vec());
            }
        }
    }
    None
}

fn build_this_module_plan(
    buffer: &[u8],
    btf: Option<&[u8]>,
) -> Result<Option<LayoutPlan>> {
    let elf = Elf::parse(buffer)?;
    if !elf.is_64 || !elf.little_endian {
        log::warn!("this_module layout patch only supports little-endian ELF64");
        return Ok(None);
    }

    let Some(section) = find_section(&elf, buffer, ".gnu.linkonce.this_module")? else {
        return Ok(None);
    };
    if section.sh_size == 0 || section.sh_size > THIS_MOD_CAP {
        log::warn!(
            "Unexpected .gnu.linkonce.this_module size {}, skipping layout patch",
            section.sh_size
        );
        return Ok(None);
    }

    let Some(modname) = modinfo_name(buffer, &elf) else {
        log::warn!("No module name in .modinfo, skipping this_module layout patch");
        return Ok(None);
    };
    if modname.len() + 1 > MODULE_NAME_LEN {
        log::warn!("Module name is too long for struct module, skipping layout patch");
        return Ok(None);
    }

    let mod_data = &buffer[section.sh_offset..section.sh_offset + section.sh_size];
    let mut build_name_off = None;
    for index in 0..=mod_data.len().saturating_sub(modname.len() + 1) {
        if &mod_data[index..index + modname.len()] == modname.as_slice()
            && mod_data[index + modname.len()] == 0
            && (index == 0 || mod_data[index - 1] == 0)
        {
            build_name_off = Some(u32::try_from(index).context("name offset overflow")?);
            break;
        }
    }
    let Some(build_name_off) = build_name_off else {
        log::warn!("Cannot locate module name inside this_module, skipping layout patch");
        return Ok(None);
    };

    // Resolve symbol names once so relocation entries can identify init/exit.
    let mut symbol_names = std::collections::HashMap::new();
    for (index, symbol) in elf.syms.iter().enumerate() {
        if let Some(name) = elf.strtab.get_at(symbol.st_name) {
            symbol_names.insert(index, name.to_owned());
        }
    }

    let shoff = usize::try_from(elf.header.e_shoff).context("section table offset overflow")?;
    let shentsize = usize::from(elf.header.e_shentsize);
    let section_header_offset = shoff
        .checked_add(
            section
                .index
                .checked_mul(shentsize)
                .context("section header offset overflow")?,
        )
        .context("section header offset overflow")?;

    let mut build_init_off = None;
    let mut build_exit_off = None;
    let mut reloc_sections = Vec::new();

    for (index, reloc) in elf.section_headers.iter().enumerate() {
        if reloc.sh_type != section_header::SHT_RELA
            || reloc.sh_info as usize != section.index
        {
            continue;
        }

        let sh_offset =
            usize::try_from(reloc.sh_offset).context("relocation offset overflow")?;
        let sh_size =
            usize::try_from(reloc.sh_size).context("relocation size overflow")?;
        let end = sh_offset.checked_add(sh_size).context("relocation range overflow")?;
        if end > buffer.len() {
            bail!("Relocation section {index} is outside module buffer");
        }
        reloc_sections.push(SectionInfo {
            index,
            sh_offset,
            sh_size,
            sh_addralign: usize::try_from(reloc.sh_addralign).unwrap_or(1).max(1),
            sh_entsize: usize::try_from(reloc.sh_entsize)
                .ok()
                .filter(|size| *size >= 24)
                .unwrap_or(24),
        });

        let entry_size = reloc_sections
            .last()
            .map(|section| section.sh_entsize)
            .unwrap_or(24)
            .max(24);
        let mut offset = sh_offset;
        while offset + 24 <= end {
            let r_offset = read_u64(buffer, offset).context("Cannot read relocation offset")?;
            let r_info = read_u64(buffer, offset + 8).context("Cannot read relocation info")?;
            let symbol_index = (r_info >> 32) as usize;
            if let Some(name) = symbol_names.get(&symbol_index) {
                if name == "init_module" {
                    build_init_off = Some(u32::try_from(r_offset).context("init offset overflow")?);
                } else if name == "cleanup_module" {
                    build_exit_off = Some(u32::try_from(r_offset).context("exit offset overflow")?);
                }
            }
            offset = offset
                .checked_add(entry_size)
                .context("relocation iteration overflow")?;
        }
    }

    let Some(build_init_off) = build_init_off else {
        log::warn!("Cannot locate init_module relocation, skipping this_module layout patch");
        return Ok(None);
    };

    let build = ModLayout {
        size: u32::try_from(section.sh_size).context("module size overflow")?,
        name_off: build_name_off,
        init_off: build_init_off,
        exit_off: build_exit_off,
    };
    if !mod_layout_valid(&build) {
        bail!("Invalid build-time struct module layout: {build:?}");
    }

    let Some(btf) = btf else {
        log::warn!("/sys/kernel/btf/vmlinux unavailable; skipping layout patch");
        return Ok(None);
    };
    let Some(target) = parse_btf_module(btf) else {
        log::warn!("Cannot find struct module in vmlinux BTF; skipping layout patch");
        return Ok(None);
    };
    if !mod_layout_valid(&target) {
        bail!("Invalid target struct module layout from BTF: {target:?}");
    }

    log::info!(
        "struct module layout: build size={:#x} name={:#x} init={:#x} exit={:#x}, target size={:#x} name={:#x} init={:#x} exit={:#x}",
        build.size,
        build.name_off,
        build.init_off,
        build.exit_off.unwrap_or(0),
        target.size,
        target.name_off,
        target.init_off,
        target.exit_off.unwrap_or(0),
    );

    Ok(Some(LayoutPlan {
        section,
        build,
        target,
        modname,
        reloc_sections,
        section_header_offset,
        little_endian: elf.little_endian,
    }))
}

fn apply_plan(buffer: &mut Vec<u8>, plan: &LayoutPlan) -> Result<()> {
    let same = plan.target.size == plan.build.size
        && plan.target.name_off == plan.build.name_off
        && plan.target.init_off == plan.build.init_off
        && plan.target.exit_off == plan.build.exit_off;
    if same {
        log::info!("struct module layout matches target, keeping this_module as-is");
        return Ok(());
    }

    let new_offset = align_up(buffer.len(), 64)?;
    let new_end = new_offset
        .checked_add(THIS_MOD_CAP)
        .context("this_module buffer overflow")?;
    buffer.resize(new_end, 0);

    let name_start = new_offset + plan.target.name_off as usize;
    let name_end = name_start + plan.modname.len();
    buffer[name_start..name_end].copy_from_slice(&plan.modname);
    // The replacement section was zero-filled by resize; name is NUL padded.

    for reloc in &plan.reloc_sections {
        let mut offset = reloc.sh_offset;
        let end = reloc.sh_offset + reloc.sh_size;
        let entry_size = reloc.sh_entsize.max(24);
        while offset + 24 <= end {
            let r_offset = read_u64(buffer, offset).context("Cannot read relocation offset")?;
            if r_offset == plan.build.init_off as u64 {
                write_elf_word(
                    buffer,
                    offset,
                    plan.target.init_off as u64,
                    plan.little_endian,
                )?;
            } else if plan.build.exit_off == Some(r_offset as u32) {
                if let Some(exit_off) = plan.target.exit_off {
                    write_elf_word(
                        buffer,
                        offset,
                        exit_off as u64,
                        plan.little_endian,
                    )?;
                }
            }
            offset = offset
                .checked_add(entry_size)
                .context("relocation iteration overflow")?;
        }
    }

    // Elf64_Shdr: sh_offset at +0x18, sh_size at +0x20, sh_addralign at +0x30.
    write_elf_word(
        buffer,
        plan.section_header_offset + 0x18,
        new_offset as u64,
        plan.little_endian,
    )?;
    write_elf_word(
        buffer,
        plan.section_header_offset + 0x20,
        THIS_MOD_CAP as u64,
        plan.little_endian,
    )?;
    write_elf_word(
        buffer,
        plan.section_header_offset + 0x30,
        plan.section.sh_addralign.max(64) as u64,
        plan.little_endian,
    )?;

    log::warn!(
        "Rebuilt .gnu.linkonce.this_module for target layout: size={:#x} name={:#x} init={:#x} exit={:#x}",
        plan.target.size,
        plan.target.name_off,
        plan.target.init_off,
        plan.target.exit_off.unwrap_or(0),
    );
    Ok(())
}

/// Patch a module image before `init_module()` if its `struct module` layout
/// differs from the running kernel reported by `/sys/kernel/btf/vmlinux`.
///
/// Modules without an inferable build layout are left untouched for backward
/// compatibility.  A recognized layout mismatch that cannot be rebuilt is an
/// error so we do not hand the kernel an image that is known to panic.
pub fn patch_this_module_layout(buffer: &mut Vec<u8>) -> Result<()> {
    let btf = match fs::read("/sys/kernel/btf/vmlinux") {
        Ok(data) => Some(data),
        Err(error) => {
            log::warn!("Cannot read /sys/kernel/btf/vmlinux: {error}");
            None
        }
    };
    patch_this_module_layout_with_btf(buffer, btf.as_deref())
}

fn patch_this_module_layout_with_btf(buffer: &mut Vec<u8>, btf: Option<&[u8]>) -> Result<()> {
    let plan = build_this_module_plan(buffer, btf)?;
    if let Some(plan) = plan {
        apply_plan(buffer, &plan)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_module_btf(size: u32, name_off: u32, init_off: u32, exit_off: u32) -> Vec<u8> {
        let strings = b"\0module\0name\0init\0exit\0";
        let module_name = 1u32;
        let name_name = 8u32;
        let init_name = 13u32;
        let exit_name = 18u32;

        let mut types = Vec::new();
        types.extend_from_slice(&module_name.to_le_bytes());
        types.extend_from_slice(&((BTF_KIND_STRUCT << 24) | 3).to_le_bytes());
        types.extend_from_slice(&size.to_le_bytes());
        for (name, offset) in [
            (name_name, name_off),
            (init_name, init_off),
            (exit_name, exit_off),
        ] {
            types.extend_from_slice(&name.to_le_bytes());
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&(offset * 8).to_le_bytes());
        }

        let mut btf = Vec::new();
        btf.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        btf.push(1);
        btf.push(0);
        btf.extend_from_slice(&24u32.to_le_bytes());
        btf.extend_from_slice(&0u32.to_le_bytes());
        btf.extend_from_slice(&(types.len() as u32).to_le_bytes());
        btf.extend_from_slice(&(types.len() as u32).to_le_bytes());
        btf.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        btf.extend_from_slice(&types);
        btf.extend_from_slice(strings);
        btf
    }

    #[test]
    fn parses_module_layout_from_btf() {
        let btf = synthetic_module_btf(0x440, 0x18, 0x170, 0x3d8);
        let layout = parse_btf_module(&btf).expect("layout");
        assert_eq!(
            layout,
            ModLayout {
                size: 0x440,
                name_off: 0x18,
                init_off: 0x170,
                exit_off: Some(0x3d8),
            }
        );
    }

    #[test]
    fn parses_real_host_btf_if_available() {
        let Ok(btf) = fs::read("/sys/kernel/btf/vmlinux") else {
            return;
        };
        let layout = parse_btf_module(&btf).expect("struct module in host BTF");
        assert!(layout.size >= 128);
        assert!(layout.name_off < layout.size);
        assert!(layout.init_off < layout.size);
    }

    #[test]
    fn rebuilds_this_module_for_target_layout() {
        let Some(path) = std::env::var_os("KSU_TEST_KO") else {
            return;
        };
        let original = fs::read(&path).expect("read test module");
        let btf = synthetic_module_btf(0x440, 0x18, 0x170, 0x3d8);
        let mut buffer = original.clone();
        patch_this_module_layout_with_btf(&mut buffer, Some(&btf)).expect("patch module");

        let elf = Elf::parse(&buffer).expect("patched ELF");
        let section = find_section(&elf, &buffer, ".gnu.linkonce.this_module")
            .expect("find section")
            .expect("section present");
        assert_eq!(section.sh_size, THIS_MOD_CAP);
        let new_section = &buffer[section.sh_offset..section.sh_offset + section.sh_size];
        assert_eq!(&new_section[0x18..0x18 + 9], b"kernelsu\0");

        let mut reloc_offsets = Vec::new();
        for header in elf.section_headers.iter() {
            if header.sh_type != section_header::SHT_RELA
                || header.sh_info as usize != section.index
            {
                continue;
            }
            let start = header.sh_offset as usize;
            let end = start + header.sh_size as usize;
            let mut offset = start;
            while offset + 24 <= end {
                reloc_offsets.push(read_u64(&buffer, offset).unwrap());
                offset += 24;
            }
        }
        assert!(reloc_offsets.contains(&0x170));
        assert!(reloc_offsets.contains(&0x3d8));
        assert!(!reloc_offsets.contains(&0x3c8));

        // The original section header table and strings still parse.
        Elf::parse(&buffer).expect("patched ELF reparses");
    }
}

