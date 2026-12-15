//! `dxp4800-sbom-generate`: emit a minimal SPDX 2.3 JSON SBOM from an
//! mkosi package manifest.
//!
//! Rust port of `tools/sbom-generate.py`. Same document shape
//! (sorted keys, 2-space indent), same namespace scheme, same stdout
//! line, same exit codes.

use std::path::PathBuf;

use dxp4800_core::{json_sorted_string, sha256_hex_bytes};
use serde_json::{Map, Value};

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-sbom-generate --manifest FILE --image-version VER --image-checksum SHA --output FILE"
    );
    std::process::exit(2);
}

fn main() {
    let mut manifest: Option<PathBuf> = None;
    let mut version: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => manifest = args.next().map(PathBuf::from),
            "--image-version" => version = args.next(),
            "--image-checksum" => checksum = args.next(),
            "--output" => output = args.next().map(PathBuf::from),
            _ => usage(),
        }
    }
    let (Some(manifest), Some(version), Some(checksum), Some(output)) =
        (manifest, version, checksum, output)
    else {
        usage();
    };
    let text = std::fs::read_to_string(&manifest).unwrap_or_else(|e| {
        eprintln!("error: cannot read {}: {e}", manifest.display());
        std::process::exit(1);
    });
    let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("error: unrecognized manifest shape ({e})");
        std::process::exit(1);
    });
    let packages: &[Value] = match &parsed {
        Value::Object(map) => map
            .get("packages")
            .or_else(|| map.get("Packages"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        Value::Array(items) => items,
        _ => {
            eprintln!("error: unrecognized manifest shape");
            std::process::exit(1);
        }
    };

    let doc_namespace = format!(
        "https://github.com/chalharu/dxp4800-plus-debian-image/sbom/dxp4800-host-{version}-{}",
        &sha256_hex_bytes(checksum.as_bytes())[..12]
    );

    let mut spdx_packages: Vec<Value> = vec![pkg_object(
        "SPDXRef-Image",
        "dxp4800-host",
        &version,
        Some(&checksum),
    )];
    let mut relationships: Vec<Value> =
        vec![rel_object("SPDXRef-DOCUMENT", "SPDXRef-Image", "DESCRIBES")];
    for pkg in packages {
        let (name, ver) = match pkg {
            Value::Object(map) => (
                map.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                map.get("version")
                    .map(stringify_value)
                    .unwrap_or_else(|| "unknown".to_string()),
            ),
            Value::String(s) => (s.clone(), "unknown".to_string()),
            other => (other.to_string(), "unknown".to_string()),
        };
        let reference = format!("SPDXRef-Package-{name}");
        spdx_packages.push(pkg_object(
            &reference,
            &format!("debian:{name}"),
            &ver,
            None,
        ));
        relationships.push(rel_object("SPDXRef-Image", &reference, "CONTAINS"));
    }

    // Fix the per-package verification code: the Image entry carries the
    // tarball checksum; package entries carry NOASSERTION like the Python
    // tool (only the Image has a verificationCode).
    let mut document = Map::new();
    document.insert(
        "spdxVersion".to_string(),
        Value::String("SPDX-2.3".to_string()),
    );
    document.insert(
        "dataLicense".to_string(),
        Value::String("CC0-1.0".to_string()),
    );
    document.insert(
        "SPDXID".to_string(),
        Value::String("SPDXRef-DOCUMENT".to_string()),
    );
    document.insert(
        "name".to_string(),
        Value::String(format!("dxp4800-host-{version}")),
    );
    document.insert(
        "documentNamespace".to_string(),
        Value::String(doc_namespace),
    );
    let mut creation = Map::new();
    creation.insert(
        "created".to_string(),
        Value::String("1970-01-01T00:00:00Z".to_string()),
    );
    creation.insert(
        "creators".to_string(),
        Value::Array(vec![Value::String(
            "Tool: dxp4800-sbom-generate".to_string(),
        )]),
    );
    document.insert("creationInfo".to_string(), Value::Object(creation));
    document.insert("packages".to_string(), Value::Array(spdx_packages));
    document.insert("relationships".to_string(), Value::Array(relationships));

    let text = json_sorted_string(&Value::Object(document));
    if let Err(e) = std::fs::write(&output, text.as_bytes()) {
        eprintln!("error: cannot write {}: {e}", output.display());
        std::process::exit(1);
    }
    println!("wrote {} ({} packages)", output.display(), packages.len());
}

fn stringify_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "unknown".to_string(),
        _ => v.to_string(),
    }
}

fn pkg_object(spdx_id: &str, name: &str, version: &str, checksum: Option<&str>) -> Value {
    let mut m = Map::new();
    m.insert("SPDXID".to_string(), Value::String(spdx_id.to_string()));
    m.insert("name".to_string(), Value::String(name.to_string()));
    m.insert(
        "versionInfo".to_string(),
        Value::String(version.to_string()),
    );
    m.insert(
        "supplier".to_string(),
        Value::String("NOASSERTION".to_string()),
    );
    m.insert(
        "downloadLocation".to_string(),
        Value::String("NOASSERTION".to_string()),
    );
    m.insert("filesAnalyzed".to_string(), Value::Bool(false));
    // Only the Image entry carries a verificationCode (the tarball
    // checksum); package entries carry NOASSERTION licensing only.
    if let Some(sum) = checksum {
        let mut vc = Map::new();
        vc.insert(
            "packageVerificationCodeValue".to_string(),
            Value::String(sum.to_string()),
        );
        m.insert("verificationCode".to_string(), Value::Object(vc));
    }
    m.insert(
        "licenseConcluded".to_string(),
        Value::String("NOASSERTION".to_string()),
    );
    m.insert(
        "licenseDeclared".to_string(),
        Value::String("NOASSERTION".to_string()),
    );
    m.insert(
        "copyrightText".to_string(),
        Value::String("NOASSERTION".to_string()),
    );
    Value::Object(m)
}

fn rel_object(a: &str, b: &str, kind: &str) -> Value {
    let mut m = Map::new();
    m.insert("spdxElementId".to_string(), Value::String(a.to_string()));
    m.insert(
        "relatedSpdxElement".to_string(),
        Value::String(b.to_string()),
    );
    m.insert(
        "relationshipType".to_string(),
        Value::String(kind.to_string()),
    );
    Value::Object(m)
}
