//! Syncrepl cookie file: atomic persist + load.
//!
//! The cookie is opaque server bytes. It is written atomically
//! (tmp file + rename, mode 0600) on every resume-point advance so a
//! client restart resubscribes with the newest cookie and skips the
//! already-seen present instead of replaying it.

use std::io;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Load the stored cookie. Missing file reads as "no cookie" (initial
/// full present); any other read failure is loud (a silently empty
/// resume point would replay the whole present on every restart).
pub fn load_cookie(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Persist the cookie atomically: write tmp + fsync + rename, mode
/// 0600. The cookie authenticates nothing by itself, but it selects
/// the resume point — a half-written file must never be read back.
pub fn save_cookie(path: &Path, cookie: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let result: io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(cookie)?;
        f.sync_all()?;
        // Mode fixed explicitly: the tmp file must be 0600 even when
        // the process umask is permissive.
        let mut perms = f.metadata()?.permissions();
        perms.set_mode(0o600);
        f.set_permissions(perms)?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Short hex fingerprint for logs: proves cookie continuity without
/// dumping opaque server bytes into logs.
pub fn fingerprint(cookie: &[u8]) -> String {
    let mut out = String::with_capacity(cookie.len().min(8) * 2 + 8);
    for b in cookie.iter().take(8) {
        out.push_str(&format!("{b:02x}"));
    }
    if cookie.len() > 8 {
        out.push_str(&format!("..{}", cookie.len()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "dxp4800-ldap-sync-test-{}-{}.cookie",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn missing_file_reads_as_no_cookie() {
        let p = tmp_path("missing");
        assert_eq!(load_cookie(&p).unwrap(), None);
    }

    #[test]
    fn save_load_roundtrip_is_exact() {
        let p = tmp_path("roundtrip");
        let cookie = b"\x30\x0c\x02\x01\x02\x04\x00\x80\x00synccookie-bytes";
        save_cookie(&p, cookie).unwrap();
        assert_eq!(load_cookie(&p).unwrap(), Some(cookie.to_vec()));
        // Mode is 0600 even under a permissive umask.
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Overwrite replaces atomically.
        let cookie2 = b"second";
        save_cookie(&p, cookie2).unwrap();
        assert_eq!(load_cookie(&p).unwrap(), Some(cookie2.to_vec()));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn fingerprint_is_stable_short_and_bounded() {
        let cookie = b"0123456789abcdef";
        let f1 = fingerprint(cookie);
        let f2 = fingerprint(cookie);
        assert_eq!(f1, f2);
        assert!(f1.len() < cookie.len() * 2);
        assert_eq!(fingerprint(b""), "");
        assert_eq!(fingerprint(b"ab"), "6162");
    }
}
