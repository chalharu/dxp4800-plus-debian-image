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
    let (result, added) = repack(
        &original,
        &[("usr/lib/x.rules".to_string(), src)],
        0,
    )
    .unwrap();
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
    assert!(
        repack(&plain, &[("/abs".to_string(), src)], 0).is_err()
    );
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
