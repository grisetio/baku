//! Bounded, read-only ELF64 inspection for the Linux runtime closure.
//!
//! Only the facts the dynamic loader uses to find a program's runtime are
//! read: the requested interpreter (`PT_INTERP`) and the `DT_NEEDED`,
//! `DT_SONAME`, `DT_RPATH` and `DT_RUNPATH` strings. Every read is seeked and
//! size-capped, so a multi-hundred-megabyte library costs a few small reads,
//! and every offset is checked against the file length before use. Only the
//! referenced strings are read: large C++ libraries carry dynamic string
//! tables of tens of megabytes.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const ELF_HEADER_BYTES: usize = 64;
const PHDR_BYTES: u64 = 56;
const DYN_BYTES: u64 = 16;
const MAX_PHNUM: u64 = 1024;
const MAX_PHENTSIZE: u64 = 1024;
const MAX_INTERP_BYTES: u64 = 4096;
const MAX_DYN_ENTRIES: u64 = 4096;
/// Longest single dynamic string read (long store `DT_RUNPATH`s fit).
const MAX_STRING_BYTES: u64 = 64 << 10;
/// Total dynamic string bytes read per object.
const MAX_STRING_TOTAL: u64 = 4 << 20;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

/// `e_machine` of the running architecture.
#[cfg(target_arch = "x86_64")]
pub(super) const NATIVE_MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
pub(super) const NATIVE_MACHINE: u16 = 183;

/// Loader-relevant facts of one ELF64 object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ElfInfo {
    pub interp: Option<PathBuf>,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
}

/// Why an object was refused. The dynamic loader skips objects of another
/// class or architecture while searching and refuses everything else, so the
/// two cases stay distinct.
#[derive(Debug)]
pub(super) enum ElfError {
    /// A well-formed ELF object for another class, byte order or machine.
    Incompatible(String),
    /// Not ELF, truncated, out of bounds or unreadable.
    Invalid(String),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incompatible(message) => write!(f, "incompatible ELF object: {message}"),
            Self::Invalid(message) => write!(f, "invalid ELF object: {message}"),
        }
    }
}

impl std::error::Error for ElfError {}

fn invalid(path: &Path, what: impl fmt::Display) -> ElfError {
    ElfError::Invalid(format!("{}: {what}", path.display()))
}

/// One file-backed `PT_LOAD` segment.
#[derive(Clone, Copy, Debug)]
struct Load {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

struct Reader<'a> {
    file: File,
    len: u64,
    path: &'a Path,
}

impl Reader<'_> {
    /// Reads exactly `size` bytes at `offset`, both checked against the file.
    fn read_at(&mut self, offset: u64, size: u64) -> Result<Vec<u8>, ElfError> {
        let end = offset
            .checked_add(size)
            .ok_or_else(|| invalid(self.path, "offset overflow"))?;
        if end > self.len {
            return Err(invalid(self.path, "range beyond end of file"));
        }
        let size = usize::try_from(size).map_err(|_| invalid(self.path, "range too large"))?;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|error| invalid(self.path, error))?;
        let mut bytes = vec![0; size];
        self.file
            .read_exact(&mut bytes)
            .map_err(|error| invalid(self.path, error))?;
        Ok(bytes)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// Parses the loader view of a native ELF64 little-endian object.
pub(super) fn parse_elf64(path: &Path) -> Result<ElfInfo, ElfError> {
    let file = File::open(path).map_err(|error| invalid(path, error))?;
    let len = file.metadata().map_err(|error| invalid(path, error))?.len();
    let mut reader = Reader { file, len, path };
    if len < ELF_HEADER_BYTES as u64 {
        return Err(invalid(path, "truncated ELF header"));
    }
    let header = reader.read_at(0, ELF_HEADER_BYTES as u64)?;
    if header[..4] != *b"\x7fELF" {
        return Err(invalid(path, "not an ELF file"));
    }
    if header[4] != 2 {
        return Err(ElfError::Incompatible(format!(
            "{}: not ELFCLASS64",
            path.display()
        )));
    }
    if header[5] != 1 {
        return Err(ElfError::Incompatible(format!(
            "{}: not little-endian",
            path.display()
        )));
    }
    let machine = u16_at(&header, 18);
    if machine != NATIVE_MACHINE {
        return Err(ElfError::Incompatible(format!(
            "{}: e_machine {machine} is not native",
            path.display()
        )));
    }
    let phoff = u64_at(&header, 32);
    let phentsize = u64::from(u16_at(&header, 54));
    let phnum = u64::from(u16_at(&header, 56));
    if !(PHDR_BYTES..=MAX_PHENTSIZE).contains(&phentsize) {
        return Err(invalid(path, format!("bad e_phentsize {phentsize}")));
    }
    if phnum > MAX_PHNUM {
        return Err(invalid(path, format!("too many program headers: {phnum}")));
    }
    let table_bytes = phnum
        .checked_mul(phentsize)
        .ok_or_else(|| invalid(path, "program header table overflow"))?;
    let table = reader.read_at(phoff, table_bytes)?;

    let mut loads = Vec::new();
    let mut interp = None;
    let mut dynamic = None;
    for index in 0..phnum as usize {
        let base = index * phentsize as usize;
        let entry = &table[base..base + PHDR_BYTES as usize];
        let kind = u32_at(entry, 0);
        let offset = u64_at(entry, 8);
        let vaddr = u64_at(entry, 16);
        let filesz = u64_at(entry, 32);
        let end = offset
            .checked_add(filesz)
            .ok_or_else(|| invalid(path, "segment overflow"))?;
        if matches!(kind, PT_LOAD | PT_DYNAMIC | PT_INTERP) && end > len {
            return Err(invalid(path, "segment beyond end of file"));
        }
        match kind {
            PT_LOAD if filesz > 0 => {
                vaddr
                    .checked_add(filesz)
                    .ok_or_else(|| invalid(path, "segment address overflow"))?;
                loads.push(Load {
                    vaddr,
                    offset,
                    filesz,
                });
            }
            PT_INTERP => {
                if interp.is_some() {
                    return Err(invalid(path, "duplicate PT_INTERP"));
                }
                interp = Some((offset, filesz));
            }
            PT_DYNAMIC => {
                if dynamic.is_some() {
                    return Err(invalid(path, "duplicate PT_DYNAMIC"));
                }
                dynamic = Some((offset, filesz));
            }
            _ => {}
        }
    }

    let mut info = ElfInfo::default();
    if let Some((offset, size)) = interp {
        if size == 0 || size > MAX_INTERP_BYTES {
            return Err(invalid(path, "bad PT_INTERP size"));
        }
        let bytes = reader.read_at(offset, size)?;
        let text = c_string(&bytes, 0).ok_or_else(|| invalid(path, "bad PT_INTERP string"))?;
        if text.is_empty() {
            return Err(invalid(path, "empty PT_INTERP"));
        }
        info.interp = Some(PathBuf::from(text));
    }
    if let Some((offset, size)) = dynamic {
        read_dynamic(&mut reader, &loads, offset, size, &mut info)?;
    }
    Ok(info)
}

fn read_dynamic(
    reader: &mut Reader<'_>,
    loads: &[Load],
    offset: u64,
    size: u64,
    info: &mut ElfInfo,
) -> Result<(), ElfError> {
    let path = reader.path;
    let count = size / DYN_BYTES;
    if count > MAX_DYN_ENTRIES {
        return Err(invalid(path, "too many dynamic entries"));
    }
    let bytes = reader.read_at(offset, count * DYN_BYTES)?;
    let mut strtab = None;
    let mut strsz = None;
    let mut needed = Vec::new();
    let mut soname = None;
    let mut rpath = Vec::new();
    let mut runpath = Vec::new();
    for entry in bytes.as_chunks::<{ DYN_BYTES as usize }>().0 {
        let tag = u64_at(entry, 0);
        let value = u64_at(entry, 8);
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed.push(value),
            DT_STRTAB => strtab = Some(value),
            DT_STRSZ => strsz = Some(value),
            DT_SONAME => soname = Some(value),
            DT_RPATH => rpath.push(value),
            DT_RUNPATH => runpath.push(value),
            _ => {}
        }
    }
    if needed.is_empty() && soname.is_none() && rpath.is_empty() && runpath.is_empty() {
        return Ok(());
    }
    let (Some(strtab), Some(strsz)) = (strtab, strsz) else {
        return Err(invalid(path, "dynamic strings without DT_STRTAB/DT_STRSZ"));
    };
    if strsz == 0 {
        return Err(invalid(path, "empty DT_STRSZ"));
    }
    let end = strtab
        .checked_add(strsz)
        .ok_or_else(|| invalid(path, "string table overflow"))?;
    let load = loads
        .iter()
        .find(|load| {
            load.vaddr <= strtab
                && load
                    .vaddr
                    .checked_add(load.filesz)
                    .is_some_and(|limit| end <= limit)
        })
        .ok_or_else(|| invalid(path, "DT_STRTAB is outside every file-backed PT_LOAD"))?;
    let file_offset = load
        .offset
        .checked_add(strtab - load.vaddr)
        .ok_or_else(|| invalid(path, "string table offset overflow"))?;
    let mut budget = MAX_STRING_TOTAL;
    let mut string = |offset: u64| -> Result<String, ElfError> {
        if offset >= strsz {
            return Err(invalid(
                path,
                format!("dynamic string {offset} is outside DT_STRSZ"),
            ));
        }
        let size = (strsz - offset).min(MAX_STRING_BYTES);
        budget = budget
            .checked_sub(size)
            .ok_or_else(|| invalid(path, "too many dynamic string bytes"))?;
        let at = file_offset
            .checked_add(offset)
            .ok_or_else(|| invalid(path, "string offset overflow"))?;
        let bytes = reader.read_at(at, size)?;
        c_string(&bytes, 0)
            .map(str::to_owned)
            .ok_or_else(|| invalid(path, format!("bad dynamic string at {offset}")))
    };
    for offset in needed {
        info.needed.push(string(offset)?);
    }
    if let Some(offset) = soname {
        info.soname = Some(string(offset)?);
    }
    for offset in rpath {
        info.rpath
            .extend(string(offset)?.split(':').map(str::to_owned));
    }
    for offset in runpath {
        info.runpath
            .extend(string(offset)?.split(':').map(str::to_owned));
    }
    Ok(())
}

/// The NUL-terminated UTF-8 string starting at `start`, if it is complete.
fn c_string(bytes: &[u8], start: usize) -> Option<&str> {
    let rest = bytes.get(start..)?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}

/// Synthetic ELF64 objects for unit tests.
#[cfg(test)]
pub(super) mod testing {
    use super::*;

    /// Virtual address of the single `PT_LOAD` that maps the whole file.
    const BASE: u64 = 0x40_0000;

    #[derive(Clone, Debug)]
    pub(in crate::sandbox) struct Synth {
        pub class: u8,
        pub data: u8,
        pub machine: u16,
        pub interp: Option<String>,
        pub soname: Option<String>,
        pub needed: Vec<String>,
        pub rpath: Option<String>,
        pub runpath: Option<String>,
        /// Emit a `PT_DYNAMIC` even with no strings.
        pub dynamic: bool,
    }

    impl Synth {
        /// A static native executable: one header and one `PT_LOAD`.
        pub fn native() -> Self {
            Self {
                class: 2,
                data: 1,
                machine: NATIVE_MACHINE,
                interp: None,
                soname: None,
                needed: Vec::new(),
                rpath: None,
                runpath: None,
                dynamic: false,
            }
        }

        pub fn interp(mut self, path: &str) -> Self {
            self.interp = Some(path.to_owned());
            self
        }

        pub fn soname(mut self, name: &str) -> Self {
            self.soname = Some(name.to_owned());
            self
        }

        pub fn needs(mut self, names: &[&str]) -> Self {
            self.needed = names.iter().map(|name| (*name).to_owned()).collect();
            self
        }

        pub fn rpath(mut self, value: &str) -> Self {
            self.rpath = Some(value.to_owned());
            self
        }

        pub fn runpath(mut self, value: &str) -> Self {
            self.runpath = Some(value.to_owned());
            self
        }

        pub fn bytes(&self) -> Vec<u8> {
            let has_dynamic = self.dynamic
                || self.soname.is_some()
                || !self.needed.is_empty()
                || self.rpath.is_some()
                || self.runpath.is_some();
            let phnum = 1 + u16::from(self.interp.is_some()) + u16::from(has_dynamic);
            let mut cursor = ELF_HEADER_BYTES as u64 + u64::from(phnum) * PHDR_BYTES;

            let interp = self.interp.as_ref().map(|text| {
                let mut bytes = text.as_bytes().to_vec();
                bytes.push(0);
                let at = cursor;
                cursor += bytes.len() as u64;
                (at, bytes)
            });

            let mut strtab = vec![0u8];
            let mut push = |text: &str| {
                let at = strtab.len() as u64;
                strtab.extend_from_slice(text.as_bytes());
                strtab.push(0);
                at
            };
            let mut dyns: Vec<(u64, u64)> = Vec::new();
            for name in &self.needed {
                dyns.push((DT_NEEDED, push(name)));
            }
            if let Some(name) = &self.soname {
                dyns.push((DT_SONAME, push(name)));
            }
            if let Some(value) = &self.rpath {
                dyns.push((DT_RPATH, push(value)));
            }
            if let Some(value) = &self.runpath {
                dyns.push((DT_RUNPATH, push(value)));
            }
            let strtab_at = cursor;
            cursor += strtab.len() as u64;
            cursor = cursor.next_multiple_of(8);
            let dynamic_at = cursor;
            dyns.push((DT_STRTAB, BASE + strtab_at));
            dyns.push((DT_STRSZ, strtab.len() as u64));
            dyns.push((DT_NULL, 0));
            let dynamic_len = dyns.len() as u64 * DYN_BYTES;
            let total = if has_dynamic {
                dynamic_at + dynamic_len
            } else {
                cursor
            };

            let mut out = vec![0u8; ELF_HEADER_BYTES];
            out[..4].copy_from_slice(b"\x7fELF");
            out[4] = self.class;
            out[5] = self.data;
            out[6] = 1;
            let kind: u16 = if self.interp.is_some() || self.soname.is_none() {
                2
            } else {
                3
            };
            out[16..18].copy_from_slice(&kind.to_le_bytes());
            out[18..20].copy_from_slice(&self.machine.to_le_bytes());
            out[20..24].copy_from_slice(&1u32.to_le_bytes());
            out[24..32].copy_from_slice(&BASE.to_le_bytes());
            out[32..40].copy_from_slice(&(ELF_HEADER_BYTES as u64).to_le_bytes());
            out[52..54].copy_from_slice(&(ELF_HEADER_BYTES as u16).to_le_bytes());
            out[54..56].copy_from_slice(&(PHDR_BYTES as u16).to_le_bytes());
            out[56..58].copy_from_slice(&phnum.to_le_bytes());

            let phdr = |out: &mut Vec<u8>, kind: u32, offset: u64, size: u64| {
                let mut entry = [0u8; PHDR_BYTES as usize];
                entry[..4].copy_from_slice(&kind.to_le_bytes());
                entry[4..8].copy_from_slice(&4u32.to_le_bytes());
                entry[8..16].copy_from_slice(&offset.to_le_bytes());
                entry[16..24].copy_from_slice(&(BASE + offset).to_le_bytes());
                entry[24..32].copy_from_slice(&(BASE + offset).to_le_bytes());
                entry[32..40].copy_from_slice(&size.to_le_bytes());
                entry[40..48].copy_from_slice(&size.to_le_bytes());
                entry[48..56].copy_from_slice(&8u64.to_le_bytes());
                out.extend_from_slice(&entry);
            };
            phdr(&mut out, PT_LOAD, 0, total);
            if let Some((at, bytes)) = &interp {
                phdr(&mut out, PT_INTERP, *at, bytes.len() as u64);
            }
            if has_dynamic {
                phdr(&mut out, PT_DYNAMIC, dynamic_at, dynamic_len);
            }
            if let Some((_, bytes)) = &interp {
                out.extend_from_slice(bytes);
            }
            if has_dynamic {
                out.extend_from_slice(&strtab);
                out.resize(dynamic_at as usize, 0);
                for (tag, value) in dyns {
                    out.extend_from_slice(&tag.to_le_bytes());
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            out.resize(total as usize, 0);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Synth;
    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write elf");
        path
    }

    #[test]
    fn parses_dynamic_strings_and_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = Synth::native()
            .interp("/nix/store/x-glibc/lib/ld-linux-x86-64.so.2")
            .soname("libdemo.so.1")
            .needs(&["libc.so.6", "libm.so.6"])
            .rpath("/opt/a:$ORIGIN/../lib")
            .runpath("${ORIGIN}::/nix/store/y-gcc/lib")
            .bytes();
        let info = parse_elf64(&write(dir.path(), "demo", &bytes)).unwrap();
        assert_eq!(
            info,
            ElfInfo {
                interp: Some(PathBuf::from("/nix/store/x-glibc/lib/ld-linux-x86-64.so.2")),
                soname: Some("libdemo.so.1".into()),
                needed: vec!["libc.so.6".into(), "libm.so.6".into()],
                rpath: vec!["/opt/a".into(), "$ORIGIN/../lib".into()],
                runpath: vec!["${ORIGIN}".into(), "".into(), "/nix/store/y-gcc/lib".into()],
            }
        );
    }

    #[test]
    fn static_objects_have_no_loader_facts() {
        let dir = tempfile::tempdir().unwrap();
        let info = parse_elf64(&write(dir.path(), "static", &Synth::native().bytes())).unwrap();
        assert_eq!(info, ElfInfo::default());
        let mut empty_dynamic = Synth::native();
        empty_dynamic.dynamic = true;
        let info = parse_elf64(&write(dir.path(), "dyn", &empty_dynamic.bytes())).unwrap();
        assert_eq!(info, ElfInfo::default());
    }

    #[test]
    fn rejects_foreign_and_malformed_objects() {
        let dir = tempfile::tempdir().unwrap();
        let not_elf = write(dir.path(), "script", b"#!/bin/sh\nexit 0\n------------------------------------------------------------------");
        assert!(matches!(parse_elf64(&not_elf), Err(ElfError::Invalid(_))));

        let mut class32 = Synth::native();
        class32.class = 1;
        let path = write(dir.path(), "c32", &class32.bytes());
        assert!(matches!(parse_elf64(&path), Err(ElfError::Incompatible(_))));

        let mut big = Synth::native();
        big.data = 2;
        let path = write(dir.path(), "be", &big.bytes());
        assert!(matches!(parse_elf64(&path), Err(ElfError::Incompatible(_))));

        let mut foreign = Synth::native();
        foreign.machine = if NATIVE_MACHINE == 62 { 183 } else { 62 };
        let path = write(dir.path(), "arch", &foreign.bytes());
        assert!(matches!(parse_elf64(&path), Err(ElfError::Incompatible(_))));

        let full = Synth::native().needs(&["libc.so.6"]).bytes();
        let path = write(dir.path(), "short", &full[..40]);
        assert!(matches!(parse_elf64(&path), Err(ElfError::Invalid(_))));
        let path = write(dir.path(), "cut", &full[..full.len() - 24]);
        assert!(matches!(parse_elf64(&path), Err(ElfError::Invalid(_))));

        // Point DT_STRTAB past every mapped byte.
        let mut moved = full.clone();
        let dynamic = moved.len() - 3 * DYN_BYTES as usize;
        assert_eq!(u64_at(&moved, dynamic), DT_STRTAB);
        moved[dynamic + 8..dynamic + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
        let path = write(dir.path(), "strtab", &moved);
        assert!(matches!(parse_elf64(&path), Err(ElfError::Invalid(_))));

        // A string table that runs past its PT_LOAD.
        let mut long = full.clone();
        long[dynamic + 24..dynamic + 32].copy_from_slice(&(1u64 << 20).to_le_bytes());
        let path = write(dir.path(), "strsz", &long);
        assert!(matches!(parse_elf64(&path), Err(ElfError::Invalid(_))));

        let mut many = full;
        many[56..58].copy_from_slice(&2000u16.to_le_bytes());
        let path = write(dir.path(), "phnum", &many);
        assert!(matches!(parse_elf64(&path), Err(ElfError::Invalid(_))));
    }
}
