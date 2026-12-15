//! `dxp4800-repack-initrd`: splice files into a UKI `.initrd` section.
//!
//! Rust port of `builder/repack_initrd.py`. Same CLI
//! (`--section/--out/--add TARGET=SOURCE [--mtime]`), same exit codes,
//! same `injected: <target>` stdout lines, same verification.

use std::path::PathBuf;

use dxp4800_tools::repack;

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-repack-initrd --section in.img --out out.img --add TARGET=SOURCE [...] [--mtime N]"
    );
    std::process::exit(2);
}

fn main() {
    let mut section: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut adds: Vec<(String, PathBuf)> = Vec::new();
    let mut mtime: Option<u32> = None;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--section" => section = args.next().map(PathBuf::from),
            "--out" => out = args.next().map(PathBuf::from),
            "--add" => {
                let item = args.next().unwrap_or_else(|| {
                    eprintln!("error: --add wants TARGET=SOURCE");
                    std::process::exit(2);
                });
                match item.split_once('=') {
                    Some((target, source)) => {
                        adds.push((target.to_string(), PathBuf::from(source)))
                    }
                    None => {
                        eprintln!("error: --add wants TARGET=SOURCE, got {item:?}");
                        std::process::exit(2);
                    }
                }
            }
            "--mtime" => {
                let raw = args.next().unwrap_or_else(|| usage());
                match raw.parse::<u32>() {
                    Ok(v) => mtime = Some(v),
                    Err(_) => {
                        eprintln!("error: bad --mtime {raw:?}");
                        std::process::exit(2);
                    }
                }
            }
            _ => usage(),
        }
    }
    let (Some(section), Some(out)) = (section, out) else {
        usage();
    };
    for (target, source) in &adds {
        if target.is_empty() || target.starts_with('/') || target.split('/').any(|p| p == "..") {
            eprintln!("error: bad cpio target {target:?}");
            std::process::exit(2);
        }
        if !source.is_file() {
            eprintln!("error: source missing: {}", source.display());
            std::process::exit(2);
        }
    }
    if adds.is_empty() {
        eprintln!("error: nothing to add (pass --add at least once)");
        std::process::exit(2);
    }
    let mtime = mtime.unwrap_or_else(|| {
        std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
    });
    let section_bytes = std::fs::read(&section).unwrap_or_else(|e| {
        eprintln!(
            "error: repack failed: cannot read {}: {e}",
            section.display()
        );
        std::process::exit(1);
    });
    match repack::repack(&section_bytes, &adds, mtime) {
        Ok((result, added)) => {
            if let Err(e) = std::fs::write(&out, &result) {
                eprintln!("error: repack failed: cannot write {}: {e}", out.display());
                std::process::exit(1);
            }
            for target in added {
                println!("injected: {target}");
            }
        }
        Err(e) => {
            eprintln!("error: repack failed: {e}");
            std::process::exit(1);
        }
    }
}
