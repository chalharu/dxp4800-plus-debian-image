//! Splice files into a UKI `.initrd` section.
//!
//! Faithful port of `builder/repack_initrd.py`: the section mixes a head
//! cpio (zstd frame) with non-frame bytes and further frame(s)
//! (observed real layout: [main frame][2 NUL pad bytes][firmware
//! frame]); split at the exact head frame end (tolerant decode +
//! binary search + clean-decode forward scan), inject into the head
//! cpio, recompress the head, re-attach the tail bit-identically.
//! Compression runs through the `zstd` CLI (same as the Python tool,
//! same level 19).

use std::path::Path;
use std::process::Command;

pub const MAGIC: &[u8; 6] = b"070701";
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
    while pos < total {
        if data.len() - pos < 6 || &data[pos..pos + 6] != MAGIC {
            // Zero padding: concatenated archives (microcode, modules,
            // main, firmware) are block-padded with NULs — BETWEEN
            // archives as well as after the last one (observed on a real
            // UKI head: a NUL run between the main archive's TRAILER and
            // the next archive's first record). Skip a NUL run only when
            // it leads to EOF or to another 070701 record; a zero run
            // that ends anywhere else is corruption.
            let next = data[pos..].iter().position(|&b| b != 0).map(|i| pos + i);
            match next {
                None => break, // trailing padding to EOF
                Some(k) if k > pos => {
                    pos = k;
                    continue;
                }
                _ => return Err(format!("not a newc archive at offset {pos}")),
            }
        }
        if pos + 110 > total {
            return Err(format!("truncated record header at offset {pos}"));
        }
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
        out.push(CpioRecord {
            name,
            start: pos,
            total_len: end - pos,
        });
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
        0,     // ino
        mode,  // mode
        0,     // uid
        0,     // gid
        1,     // nlink
        mtime, // mtime
        body.len() as u32,
        0,
        0,
        0,
        0, // devmajor/devminor/rdevmajor/rdevminor
        name_b.len() as u32,
        0, // check
    ];
    for f in fields {
        head.extend_from_slice(format!("{f:08x}").as_bytes());
    }
    let mut out = head;
    out.extend_from_slice(name_b.as_bytes());
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(body);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

fn zstd_invoke(args: &[&str], input: &[u8]) -> Result<std::process::Output, String> {
    // The stdin write runs on a side thread: with 100MB+ inputs AND
    // 100MB+ outputs both pipe buffers fill and a single-threaded
    // write-all-then-wait deadlocks (parent blocked writing stdin while
    // the child is blocked writing stdout). The thread is deliberately
    // detached (std::thread::spawn, not thread::scope: a scoped writer
    // provably wedges wait_with_output on this toolchain — writer
    // completes, stdin stays open, waiter polls forever), so the input
    // is an owned copy. Write errors are ignored — a child that exits
    // early (bad input) breaks the pipe, and the exit status below is
    // what governs success, not the write.
    let mut child = Command::new("zstd")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("zstd not runnable: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "zstd stdin unavailable".to_string())?;
    let owned: Vec<u8> = input.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(&owned);
    });
    let out = child
        .wait_with_output()
        .map_err(|e| format!("zstd wait failed: {e}"))?;
    let _ = writer.join();
    Ok(out)
}

fn zstd_run(args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let out = zstd_invoke(args, input)?;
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

/// `zstd -dc` keeping stdout even when trailing bytes fail the decode.
///
/// A UKI `.initrd` section mixes zstd frames with non-frame bytes
/// (observed: 2 NUL pad bytes between the main frame and the firmware
/// frame — the streaming decoder stops at the first non-frame byte and
/// exits nonzero, discarding nothing it already decoded). The caller
/// MUST verify the returned bytes (complete TRAILER-terminated cpio);
/// unverified partial output is never trusted. Empty output is failure.
pub fn decode_tolerant(data: &[u8]) -> Result<Vec<u8>, String> {
    let out = zstd_invoke(&["-dc"], data)?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    if out.stdout.is_empty() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let short: String = detail.chars().take(200).collect();
        return Err(format!("zstd decompress failed (no output): {short}"));
    }
    Ok(out.stdout)
}

fn decoded_size(prefix: &[u8]) -> usize {
    // NOTE: a prefix missing only the 4-byte frame checksum already
    // yields the FULL plain with rc 1 — size alone cannot prove a clean
    // frame end (find_head_end scans forward for rc 0 after the search).
    decode_tolerant(prefix).map(|v| v.len()).unwrap_or(0)
}

pub fn compress(data: &[u8]) -> Result<Vec<u8>, String> {
    zstd_run(&["-c", ZSTD_LEVEL], data).map_err(|e| format!("zstd compress failed: {e}"))
}

/// End offset of the head: the first complete zstd frame(s) holding a full cpio.
///
/// The whole section may decode as one stream (pure zstd: dep-based
/// stub, multi-frame main — then the head is everything). Otherwise the
/// section mixes frames with non-frame bytes (proven: a real UKI
/// section is [main frame][2 NUL pad bytes][firmware frame...], so the
/// head end sits 2 bytes BEFORE a zstd magic — no magic-offset scan can
/// ever find it). Decode tolerantly to get the verified head plain,
/// then binary-search the smallest prefix decoding to exactly those
/// bytes, then scan forward for the exact frame end: a prefix missing
/// only the 4-byte frame checksum already yields the FULL plain (rc 1,
/// "premature end"), so size alone undershoots by up to 4 bytes — the
/// first prefix with a CLEAN (rc 0) full decode is the true frame end.
/// Output size is monotone in prefix length (streaming decode), so the
/// search converges; the forward scan is bounded (16 bytes) and fails
/// loud if no clean boundary exists.
pub fn find_head_end(section: &[u8]) -> Result<usize, String> {
    if let Ok(plain) = decompress(section)
        && list_names(&plain).is_ok()
    {
        return Ok(section.len());
    }
    let plain = decode_tolerant(section)?;
    list_names(&plain)?;
    let want = plain.len();
    let (mut lo, mut hi) = (0usize, section.len());
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if decoded_size(&section[..mid]) >= want {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    for end in hi..=(hi + 16).min(section.len()) {
        let Ok(head) = decompress(&section[..end]) else {
            continue;
        };
        if head.len() != want {
            continue;
        }
        if list_names(&head).is_ok() {
            return Ok(end);
        }
    }
    Err("no clean frame boundary at the decoded head end".to_string())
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
pub fn repack(
    section: &[u8],
    adds: &[(String, std::path::PathBuf)],
    mtime: u32,
) -> Result<(Vec<u8>, Vec<String>), String> {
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
    // Directory records: the kernel cpio unpacker does NOT create missing
    // parent directories, it silently skips a file whose parent is absent
    // (proven: the injected initrd-root-device.target.d drop-in never
    // loaded because that dir does not exist in the mkosi initrd, while
    // files under existing dirs did). Emit a newc dir record for every
    // ancestor that the archive does not already describe.
    let mut dirs: std::collections::BTreeSet<String> = records
        .iter()
        .filter(|r| r.name != TRAILER)
        .map(|r| r.name.trim_end_matches('/').to_string())
        .collect();
    for (target, source) in adds {
        let mut prefix = String::new();
        let parts: Vec<&str> = target.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if dirs.insert(prefix.clone()) {
                out.extend_from_slice(&format_record(&prefix, &[], 0o040755, mtime));
            }
        }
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
    let missing: Vec<&str> = added
        .iter()
        .map(String::as_str)
        .filter(|t| !names.iter().any(|n| n == t))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "repack verification failed, missing: {}",
            missing.join(", ")
        ));
    }
    Ok((result, added))
}

#[cfg(test)]
#[path = "repack_tests.rs"]
mod tests;
