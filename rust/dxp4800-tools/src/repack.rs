//! Splice files into a UKI `.initrd` section.
//!
//! Faithful port of `builder/repack_initrd.py`: the section concatenates
//! a main cpio (zstd frame) with firmware cpio(s); split at the first
//! verified frame boundary, inject into the head cpio, recompress the
//! head, re-attach the tail bit-identically. Compression runs through
//! the `zstd` CLI (same as the Python tool, same level 19).

use std::path::Path;
use std::process::Command;

pub const MAGIC: &[u8; 6] = b"070701";
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
pub const TRAILER: &str = "TRAILER!!!";
const ZSTD_LEVEL: &str = "-19";

#[derive(Debug, Clone)]
pub struct CpioRecord {
    pub name: String,
    pub start: usize,
    pub total_len: usize,
}

fn parse_u32_hex(data: &[u8]) -> Result<u32, String> {
    let s = std::str::from_utf8(data).map_err(|e| format!("bad hex: {e}"))?;
    u32::from_str_radix(s, 16).map_err(|e| format!("bad hex {s:?}: {e}"))
}

/// Yield (name, start, total_len) for each newc record; must end at TRAILER.
pub fn parse_cpio(data: &[u8]) -> Result<Vec<CpioRecord>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let total = data.len();
    let mut found_trailer = false;
    while pos + 110 <= total {
        let head = &data[pos..pos + 110];
        if &head[..6] != MAGIC {
            return Err(format!("not a newc archive at offset {pos}"));
        }
        let filesize = parse_u32_hex(&head[54..62])? as usize;
        let namesize = parse_u32_hex(&head[94..102])? as usize;
        let name_end = pos + 110 + namesize;
        if name_end > total || name_end < pos + 111 {
            return Err("truncated name".to_string());
        }
        let name_bytes = &data[pos + 110..name_end - 1];
        let name = std::str::from_utf8(name_bytes)
            .map_err(|e| format!("bad name bytes: {e}"))?
            .to_string();
        let pad_name = (4 - ((110 + namesize) % 4)) % 4;
        let body_start = name_end + pad_name;
        let end = body_start + filesize + ((4 - (filesize % 4)) % 4);
        if end > total {
            return Err(format!("truncated body for {name:?}"));
        }
        let is_trailer = name == TRAILER;
        out.push(CpioRecord { name, start: pos, total_len: end - pos });
        pos = end;
        if is_trailer {
            // Do NOT stop at the first TRAILER: a head may concatenate
            // several complete cpio archives (microcode, modules, main),
            // and everything must be preserved — the repack copies all
            // non-TRAILER records and terminates with a single TRAILER.
            // Completeness (at least one TRAILER) is checked after the loop.
            found_trailer = true;
        }
    }
    if !found_trailer {
        return Err("no TRAILER!!! record (not a complete newc archive)".to_string());
    }
    Ok(out)
}

pub fn list_names(data: &[u8]) -> Result<Vec<String>, String> {
    Ok(parse_cpio(data)?.into_iter().map(|r| r.name).collect())
}

/// Build one newc record (mode includes the file-type bits already).
pub fn format_record(name: &str, body: &[u8], mode: u32, mtime: u32) -> Vec<u8> {
    let name_b = format!("{name}\0");
    let mut head = MAGIC.to_vec();
    let fields: [u32; 13] = [
        0,           // ino
        mode,        // mode
        0,           // uid
        0,           // gid
        1,           // nlink
        mtime,       // mtime
        body.len() as u32,
        0, 0, 0, 0, // devmajor/devminor/rdevmajor/rdevminor
        name_b.len() as u32,
        0, // check
    ];
    for f in fields {
        head.extend_from_slice(format!("{f:08x}").as_bytes());
    }
    let mut out = head;
    out.extend_from_slice(name_b.as_bytes());
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(body);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn zstd_run(args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let proc = Command::new("zstd")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("zstd not runnable: {e}"))?;
    use std::io::Write;
    let mut child = proc;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| "zstd stdin unavailable".to_string())?
        .write_all(input)
        .map_err(|e| format!("zstd write failed: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("zstd wait failed: {e}"))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let short: String = detail.chars().take(200).collect();
        return Err(format!("zstd failed: {short}"));
    }
    Ok(out.stdout)
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    zstd_run(&["-dc"], data).map_err(|e| format!("zstd decompress failed: {e}"))
}

pub fn compress(data: &[u8]) -> Result<Vec<u8>, String> {
    zstd_run(&["-c", ZSTD_LEVEL], data).map_err(|e| format!("zstd compress failed: {e}"))
}

/// End offset of the first complete zstd frame holding a full cpio.
pub fn find_head_end(section: &[u8]) -> Result<usize, String> {
    if let Ok(plain) = decompress(section)
        && list_names(&plain).is_ok()
    {
        return Ok(section.len());
    }
    let mut offsets = Vec::new();
    let mut i = 0;
    while i < section.len() {
        match section[i..].windows(4).position(|w| w == ZSTD_MAGIC) {
            Some(j) => {
                let at = i + j;
                if at > 0 {
                    offsets.push(at);
                }
                i = at + 1;
            }
            None => break,
        }
    }
    for off in offsets {
        if let Ok(plain) = decompress(&section[..off])
            && list_names(&plain).is_ok()
        {
            return Ok(off);
        }
    }
    Err("no verifiable head cpio in section".to_string())
}

/// File mode for an injected regular file (mirrors `0o100000 | st_mode & 0o777`).
pub fn inject_mode(source: &Path) -> Result<u32, String> {
    let meta = std::fs::metadata(source).map_err(|e| format!("source missing: {source:?}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(0o100000 | (meta.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(0o100644)
    }
}

/// Repack: inject `adds` (`(cpio target, source file)`) into the head
/// cpio, recompress, re-attach the tail, verify by re-splitting.
/// Returns the injected target list. `mtime` mirrors SOURCE_DATE_EPOCH-or-0.
pub fn repack(section: &[u8], adds: &[(String, std::path::PathBuf)], mtime: u32) -> Result<(Vec<u8>, Vec<String>), String> {
    // objcopy --only-section pads to PE file alignment with NULs, and
    // zstd refuses to decompress trailing garbage. A cpio archive must
    // end with TRAILER, so trailing NULs are alignment padding by
    // definition — strip them before splitting (the output is
    // recompressed without padding; ukify re-aligns when it builds).
    let mut end = section.len();
    while end > 0 && section[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err("initrd section is empty after stripping NUL padding".to_string());
    }
    let section = &section[..end];
    let head_end = find_head_end(section)?;
    let head_plain = decompress(&section[..head_end])?;
    let records = parse_cpio(&head_plain)?;
    let mut out: Vec<u8> = Vec::new();
    for rec in &records {
        if rec.name == TRAILER {
            continue;
        }
        out.extend_from_slice(&head_plain[rec.start..rec.start + rec.total_len]);
    }
    let mut added = Vec::new();
    for (target, source) in adds {
        let body = std::fs::read(source).map_err(|e| format!("source missing: {source:?}: {e}"))?;
        let mode = inject_mode(source)?;
        out.extend_from_slice(&format_record(target, &body, mode, mtime));
        added.push(target.clone());
    }
    out.extend_from_slice(&format_record(TRAILER, &[], 0, mtime));
    let new_head = compress(&out)?;
    let mut result = new_head;
    result.extend_from_slice(&section[head_end..]);
    let verify_end = find_head_end(&result)?;
    let names = list_names(&decompress(&result[..verify_end])?)?;
    let missing: Vec<&str> = added.iter().map(String::as_str).filter(|t| !names.iter().any(|n| n == t)).collect();
    if !missing.is_empty() {
        return Err(format!("repack verification failed, missing: {}", missing.join(", ")));
    }
    Ok((result, added))
}

#[cfg(test)]
#[path = "repack_tests.rs"]
mod tests;
