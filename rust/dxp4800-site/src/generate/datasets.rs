//! Mountpoint and dataset generation (split from generate).

use super::*;

pub fn gen_mountpoints(data: &Value) -> Result<GenFiles, String> {
    let points = get(get(data, "storage"), "mountpoints");
    let mut list: Vec<&str> = points
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    list.sort();
    let mut out = GenFiles::new();
    out.insert(
        "mountpoints".to_string(),
        (format!("{}\n", list.join("\n")).into_bytes(), 0o644),
    );
    Ok(out)
}

/// Render the boot gate's dataset map from `zfs/datasets.yaml`.
///
/// Review-1 item-2: the gate must verify every DECLARED dataset, not just
/// the top-level `storage.mountpoints` skeleton. The map is
/// `<zfs source>\t<mountpoint>` per line: the pool root (mountpoint
/// `/mnt/<pool>`) plus every filesystem dataset. zvols have no mountpoint
/// and are deliberately absent. Parsing is the same strict line subset
/// `site-services/zfs/datasets-apply` consumes: unknown structure fails
/// closed here rather than silently dropping a dataset from the gate.
pub fn gen_datasets(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let reference = get_str(get(data, "storage"), "datasets_ref");
    if reference.is_empty() {
        return Ok(out);
    }
    let mut candidates = vec![reference.to_string()];
    // The applicator's B-1 fallback: zfs/ preferred, root name accepted.
    if reference == "zfs/datasets.yaml" {
        candidates.push("datasets.yaml".to_string());
    } else if reference == "datasets.yaml" {
        candidates.push("zfs/datasets.yaml".to_string());
    }
    let Some(path) = candidates
        .iter()
        .map(|rel| Path::new(user_persist).join(rel))
        .find(|p| p.is_file())
    else {
        return Err(format!(
            "storage.datasets_ref is {reference} but no datasets file exists under {user_persist}"
        ));
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut pool = String::new();
    let mut name = String::new();
    let mut kind = String::new();
    let mut mountpoint = String::new();
    let mut in_entry = false;
    let mut rows: Vec<(String, String)> = Vec::new();
    let flush = |name: &mut String,
                 kind: &mut String,
                 mountpoint: &mut String,
                 in_entry: &mut bool,
                 rows: &mut Vec<(String, String)>|
     -> Result<(), String> {
        if !*in_entry {
            return Ok(());
        }
        if name.is_empty() {
            return Err("datasets file: entry without a name".to_string());
        }
        let effective = if kind.is_empty() {
            "filesystem"
        } else {
            kind.as_str()
        };
        match effective {
            "filesystem" => {
                if mountpoint.is_empty() {
                    return Err(format!("datasets file: {name} has no mountpoint"));
                }
                rows.push((name.clone(), mountpoint.clone()));
            }
            "zvol" => {}
            other => {
                return Err(format!("datasets file: {name} has unknown type {other:?}"));
            }
        }
        name.clear();
        kind.clear();
        mountpoint.clear();
        *in_entry = false;
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("pool:") {
            pool = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
        } else if let Some(rest) = line.strip_prefix("- name:") {
            flush(
                &mut name,
                &mut kind,
                &mut mountpoint,
                &mut in_entry,
                &mut rows,
            )?;
            name = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            in_entry = true;
        } else if in_entry {
            if let Some(rest) = line.strip_prefix("type:") {
                kind = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("mountpoint:") {
                mountpoint = rest
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
            }
        }
    }
    flush(
        &mut name,
        &mut kind,
        &mut mountpoint,
        &mut in_entry,
        &mut rows,
    )?;
    if pool.is_empty() {
        return Err("datasets file has no 'pool:' line (cannot verify the pool root)".to_string());
    }
    let mut lines = vec![format!("{pool}\t/mnt/{pool}")];
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    for (source, point) in rows {
        lines.push(format!("{source}\t{point}"));
    }
    out.insert(
        "datasets".to_string(),
        ((lines.join("\n") + "\n").into_bytes(), 0o644),
    );
    Ok(out)
}
