//! Snapshot manifest read/write, pruning and hashing (split from fetch).

use super::*;

pub fn snapshot_incomplete(user_persist: &Path, manifest_file: &Path) -> bool {
    let files = read_manifest(manifest_file);
    if files.is_empty() {
        return !user_persist.join("site.yaml").is_file();
    }
    for (rel, want) in &files {
        // Python: `not isinstance(rel, str) or ("/" in rel and rel.startswith("/"))`
        // (JSON object keys are always strings, so this is the starts-with-/ case).
        if rel.starts_with('/') {
            return true;
        }
        match file_sha256(&user_persist.join(rel)) {
            Some(have) if have == *want => {}
            _ => return true,
        }
    }
    false
}

pub fn write_manifest(
    manifest_file: &Path,
    placed: &[String],
    user_persist: &Path,
) -> Result<(), String> {
    let mut files = BTreeMap::new();
    for rel in placed {
        let digest = file_sha256(&user_persist.join(rel))
            .ok_or_else(|| format!("installed file {rel} unreadable for manifest"))?;
        files.insert(rel.clone(), digest);
    }
    let mut map = serde_json::Map::new();
    map.insert(
        "files".to_string(),
        Value::Object(
            files
                .into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect(),
        ),
    );
    let face = manifest_file
        .parent()
        .ok_or_else(|| format!("manifest path {} has no parent", manifest_file.display()))?;
    let parent = face;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("manifest parent {} create failed: {e}", parent.display()))?;
    let tmp = manifest_file.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = dxp4800_core::fsync_write(
        &tmp,
        dxp4800_core::json_sorted_string(&Value::Object(map)).as_bytes(),
        0o644,
    ) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("manifest write failed: {e}"));
    }
    std::fs::rename(&tmp, manifest_file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("manifest rename failed: {e}")
    })?;
    fsync_dir(parent)?;
    Ok(())
}

pub fn read_manifest(manifest_file: &Path) -> BTreeMap<String, String> {
    let Ok(text) = std::fs::read_to_string(manifest_file) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return BTreeMap::new();
    };
    match map.get("files") {
        Some(Value::Object(files)) => files
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect(),
        _ => BTreeMap::new(),
    }
}

pub fn file_sha256(path: &Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    Some(dxp4800_core::sha256_hex_bytes(&data))
}

pub fn prune_snapshot_gone(user_persist: &Path, manifest_file: &Path, placed: &BTreeSet<String>) {
    let files = read_manifest(manifest_file);
    let mut rels: Vec<&String> = files.keys().collect();
    rels.sort();
    for rel in rels {
        if placed.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() {
            continue;
        }
        if *rel == "site.yaml" {
            continue;
        }
        if std::fs::remove_file(user_persist.join(rel)).is_ok() {
            log(&format!("removed repo-deleted file: {rel}"));
        }
    }
}
