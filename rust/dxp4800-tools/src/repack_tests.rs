//! Fixture tests for the repack logic, ported from
//! `tests/test-repack-initrd.py` (same shapes: synthetic two-part
//! sections, injection + tail preservation + determinism + rejections).
//!
//! Hermetic: builds tiny newc cpios in-process, compresses with the real
//! `zstd` CLI when present, else exercises the plain path.

use super::*;
use std::process::Command;

fn has_zstd() -> bool {
    Command::new("zstd")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn make_cpio(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in files {
        out.extend_from_slice(&format_record(name, body, 0o100644, 0));
    }
    out.extend_from_slice(&format_record(TRAILER, &[], 0, 0));
    out
}

fn zstd_compress(data: &[u8]) -> Vec<u8> {
    let out = Command::new("zstd")
        .args(["-c", "-19"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(data).unwrap();
            child.wait_with_output()
        })
        .expect("zstd unavailable");
    assert!(out.status.success());
    out.stdout
}

fn section(head_files: &[(&str, &[u8])], tail_files: &[(&str, &[u8])]) -> Vec<u8> {
    let head = make_cpio(head_files);
    let tail = make_cpio(tail_files);
    if has_zstd() {
        [zstd_compress(&head), zstd_compress(&tail)].concat()
    } else {
        [head, tail].concat()
    }
}

fn src_file(dir: &std::path::Path, text: &str) -> std::path::PathBuf {
    let p = dir.join("new.rules");
    std::fs::write(&p, text).unwrap();
    p
}

#[test]
fn inject_head_preserve_tail() {
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let original = section(&[("a.txt", b"aaa")], &[("fw.bin", b"FW")]);
    let src = src_file(&dir, "RULE\n");
    let (result, added) = repack(&original, &[("usr/lib/x.rules".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["usr/lib/x.rules".to_string()]);
    let head_end = find_head_end(&result).unwrap();
    let names = list_names(&decompress(&result[..head_end]).unwrap()).unwrap();
    assert!(names.contains(&"usr/lib/x.rules".to_string()));
    assert!(names.contains(&"a.txt".to_string()));
    let orig_head_end = find_head_end(&original).unwrap();
    assert_eq!(&result[head_end..], &original[orig_head_end..]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_stream_section() {
    if !has_zstd() {
        return;
    }
    let plain = make_cpio(&[("a.txt", b"aaa")]);
    let section = zstd_compress(&plain);
    let dir = std::env::temp_dir().join(format!("repack-single-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = src_file(&dir, "N\n");
    let (result, _) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    let names = list_names(&decompress(&result).unwrap()).unwrap();
    assert!(names.contains(&"n.txt".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deterministic() {
    if !has_zstd() {
        return;
    }
    let original = section(&[("a", b"a")], &[("b", b"b")]);
    let dir = std::env::temp_dir().join(format!("repack-det-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = src_file(&dir, "N");
    let (o1, _) = repack(&original, &[("n".to_string(), src.clone())], 1234).unwrap();
    let (o2, _) = repack(&original, &[("n".to_string(), src)], 1234).unwrap();
    assert_eq!(o1, o2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_target_rejected() {
    // Mirrors the Python fixture: an absolute target on a section the
    // splitter cannot verify fails the repack loudly (the splitter
    // rejects the unverifiable section before any injection).
    let dir = std::env::temp_dir().join(format!("repack-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = src_file(&dir, "x");
    let plain = make_cpio(&[("a", b"a")]);
    assert!(repack(&plain, &[("/abs".to_string(), src)], 0).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_archive_rejected() {
    let mut bad = b"070701".to_vec();
    bad.extend_from_slice(b"00000000000000000000");
    assert!(parse_cpio(&bad).is_err());
}

#[test]
fn multi_archive_head_preserved() {
    // The repack must preserve every archive in a multi-part head,
    // not just the first: UKI .initrd sections concatenate
    // microcode/modules/main cpios, each TRAILER-terminated, and
    // dropping any of them would ship a broken initrd that still
    // verifies (the old parse stopped at the first TRAILER).
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-multi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let first = make_cpio(&[("first.txt", b"1st")]);
    let second = make_cpio(&[("second.txt", b"2nd")]);
    let mut head_plain = first;
    head_plain.extend_from_slice(&second);
    let tail = make_cpio(&[("fw.bin", b"FW")]);
    let section = [zstd_compress(&head_plain), zstd_compress(&tail)].concat();
    let src = src_file(&dir, "N\n");
    let (result, added) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["n.txt".to_string()]);
    let head_end = find_head_end(&result).unwrap();
    let names = list_names(&decompress(&result[..head_end]).unwrap()).unwrap();
    assert!(names.contains(&"first.txt".to_string()));
    assert!(names.contains(&"second.txt".to_string()));
    assert!(names.contains(&"n.txt".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn padded_section_repacks() {
    // objcopy --only-section pads to PE file alignment with NULs;
    // zstd refuses trailing garbage, so the repack strips padding
    // before splitting.
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-pad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut section = section(&[("a.txt", b"aaa")], &[("fw.bin", b"FW")]);
    section.extend_from_slice(&[0u8; 511]);
    let src = src_file(&dir, "N\n");
    let (result, added) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["n.txt".to_string()]);
    let head_end = find_head_end(&result).unwrap();
    let names = list_names(&decompress(&result[..head_end]).unwrap()).unwrap();
    assert!(names.contains(&"n.txt".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inter_frame_pad_repacks() {
    // Real UKI layout (proven on a shipped host UKI: the .initrd
    // section is [main zstd frame][2 NUL pad bytes][firmware zstd
    // frame...]): the streaming decoder stops at the pad bytes, so
    // the head end sits OFF any zstd magic and no magic-offset scan
    // can ever find it. The repack must split exactly at the first
    // frame end and preserve pad + firmware frames bit-identically.
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-interpad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let head = zstd_compress(&make_cpio(&[("a.txt", b"aaa")]));
    let mut tail = vec![0u8, 0u8];
    tail.extend_from_slice(&zstd_compress(&make_cpio(&[("fw.bin", b"FW")])));
    let section: Vec<u8> = head.iter().chain(tail.iter()).copied().collect();
    // Sanity: whole-stream strict decode really does fail here.
    assert!(decompress(&section).is_err());
    let src = src_file(&dir, "N\n");
    let (result, added) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["n.txt".to_string()]);
    let head_end = find_head_end(&result).unwrap();
    let names = list_names(&decompress(&result[..head_end]).unwrap()).unwrap();
    assert!(names.contains(&"n.txt".to_string()));
    assert!(names.contains(&"a.txt".to_string()));
    assert_eq!(&result[head_end..], &tail[..]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trailing_zero_plain_repacks() {
    // A head cpio may end with NUL padding after its final TRAILER
    // record (observed: 188 zero bytes after the last record of a
    // real UKI head cpio). The parse must accept zeros only there.
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-zeroplain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut plain = make_cpio(&[("a.txt", b"aaa")]);
    plain.extend_from_slice(&[0u8; 188]);
    let section = zstd_compress(&plain);
    let src = src_file(&dir, "N\n");
    let (result, added) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["n.txt".to_string()]);
    let names = list_names(&decompress(&result).unwrap()).unwrap();
    assert!(names.contains(&"n.txt".to_string()));
    assert!(names.contains(&"a.txt".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inter_archive_zero_padding_repacks() {
    // Concatenated archives are block-padded with NULs BETWEEN archives
    // too (real CI UKI: a NUL run between the main archive's TRAILER and
    // the next archive's first record). The parser must skip such runs
    // and keep every record; the strict "EOF-only padding" rule failed
    // the whole emit with "non-zero bytes after TRAILER padding".
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-interarch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut plain = make_cpio(&[("main.txt", b"m")]);
    plain.extend_from_slice(&[0u8; 380]); // block pad between archives
    plain.extend_from_slice(&make_cpio(&[("fw.bin", b"FW")]));
    plain.extend_from_slice(&[0u8; 188]); // trailing pad after last TRAILER
    let section = zstd_compress(&plain);
    let src = src_file(&dir, "N\n");
    let (result, added) = repack(&section, &[("n.txt".to_string(), src)], 0).unwrap();
    assert_eq!(added, vec!["n.txt".to_string()]);
    let names = list_names(&decompress(&result).unwrap()).unwrap();
    assert!(names.contains(&"main.txt".to_string()), "{names:?}");
    assert!(names.contains(&"fw.bin".to_string()), "{names:?}");
    assert!(names.contains(&"n.txt".to_string()), "{names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inject_creates_missing_parent_directories() {
    // The kernel cpio unpacker does not create missing parents: a file
    // under a directory absent from the initrd is silently skipped
    // (proven: an injected unit drop-in in a brand-new .d directory never
    // loaded, while files under existing dirs did). The repack must emit
    // dir records for every missing ancestor.
    if !has_zstd() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("repack-mkdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let section = zstd_compress(&make_cpio(&[("usr/lib/existing.txt", b"x")]));
    let src = src_file(&dir, "R\n");
    let target = "usr/lib/systemd/system/initrd-root-device.target.d/10-x.conf".to_string();
    let (result, _added) = repack(&section, &[(target.clone(), src)], 0).unwrap();
    let names = list_names(&decompress(&result).unwrap()).unwrap();
    for want in [
        "usr",
        "usr/lib",
        "usr/lib/systemd",
        "usr/lib/systemd/system",
        "usr/lib/systemd/system/initrd-root-device.target.d",
        target.as_str(),
    ] {
        assert!(names.iter().any(|n| n == want), "missing {want}: {names:?}");
    }
    // Existing dirs are not duplicated (usr/lib already present).
    assert_eq!(names.iter().filter(|n| n.as_str() == "usr/lib").count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
