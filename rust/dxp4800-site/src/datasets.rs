//! Alpha.16 datasets-apply integrated convergence planning.
//! Creation/expansion and safe allowlisted properties are automatic;
//! destructive changes require an explicit locally-consumed approval bound
//! to the exact plan digest (items + target GUIDs + declaration sha).
//! Held items degrade the run loudly (never silent success).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const PROVENANCE_PROP: &str = "com.dxp4800:managed";
pub const SAFE_PROPS: &[&str] = &[
    "compression",
    "xattr",
    "acltype",
    "relatime",
    "atime",
    "primarycache",
    "snapdir",
];
/// Properties that exist only on filesystem datasets. They must never be
/// attached to a zvol (as defaults or explicit values): `zfs set` of any
/// of them on a volume fails with "'...' does not apply to datasets of
/// this type", which turns an approved adoption into a hard apply error
/// (alpha.16.2: tank/k8s). `primarycache`, `compression` and `sync` are
/// valid on volumes and stay applicable; `volblocksize` is create-time
/// only and travels with `volsize`.
pub const FILESYSTEM_ONLY_PROPS: &[&str] = &[
    "xattr",
    "acltype",
    "atime",
    "relatime",
    "snapdir",
    "mountpoint",
    "canmount",
];
pub const DESTRUCTIVE_PROPS: &[&str] = &[
    "sync",
    "readonly",
    "canmount",
    "mountpoint",
    "quota",
    "refquota",
    "reservation",
    "volsize",
    "volblocksize",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Desired {
    pub name: String,
    pub kind: String,
    pub mountpoint: Option<String>,
    pub volsize: Option<String>,
    pub snapshot: bool,
    pub props: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Current {
    pub exists: bool,
    pub guid: Option<String>,
    pub managed: Option<String>,
    pub used: Option<u64>,
    pub volsize: Option<u64>,
    pub quota: Option<u64>,
    pub refquota: Option<u64>,
    pub reservation: Option<u64>,
    pub kind: String,
    pub props: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Action {
    Create,
    SetProps,
    Destroy,
    Noop,
    Hold(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanItem {
    pub dataset: String,
    pub guid: Option<String>,
    pub action: Action,
    pub changes: BTreeMap<String, String>,
    pub destructive: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    pub decl_sha: String,
    pub digest: String,
    pub items: Vec<PlanItem>,
}

impl Plan {
    pub fn held(&self) -> Vec<&PlanItem> {
        self.items
            .iter()
            .filter(|i| matches!(i.action, Action::Hold(_)))
            .collect()
    }
    pub fn degraded(&self) -> bool {
        !self.held().is_empty()
    }
}

pub fn parse_desired(text: &str) -> Result<Vec<Desired>, String> {
    let mut defaults: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::new();
    let mut in_defaults = false;
    let mut cur: Option<Desired> = None;
    fn flush(
        cur: &mut Option<Desired>,
        out: &mut Vec<Desired>,
        defaults: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        if let Some(mut d) = cur.take() {
            if d.name.is_empty() {
                return Err("datasets entry without name".to_string());
            }
            for (k, v) in defaults {
                // Filesystem-only defaults never attach to a zvol: even
                // one of them turns the zvol's first converge into a hard
                // `zfs set` failure (alpha.16.2).
                if d.kind == "zvol" && FILESYSTEM_ONLY_PROPS.contains(&k.as_str()) {
                    continue;
                }
                d.props.entry(k.clone()).or_insert_with(|| v.clone());
            }
            out.push(d);
        }
        Ok(())
    }
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("defaults:") {
            in_defaults = true;
            continue;
        }
        if line.starts_with("datasets:") || line.starts_with("pool:") {
            in_defaults = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("- name:") {
            flush(&mut cur, &mut out, &defaults)?;
            cur = Some(Desired {
                name: rest
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string(),
                kind: "filesystem".to_string(),
                mountpoint: None,
                volsize: None,
                snapshot: false,
                props: BTreeMap::new(),
            });
            in_defaults = false;
            continue;
        }
        let Some((key, val_raw)) = line.split_once(':') else {
            return Err(format!("datasets file: bad line {line:?}"));
        };
        let key = key.trim();
        let val = val_raw
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        if in_defaults {
            if key != "purpose" {
                defaults.insert(key.to_string(), val);
            }
            continue;
        }
        let Some(d) = cur.as_mut() else { continue };
        match key {
            "type" => d.kind = val,
            "mountpoint" => {
                if d.kind == "zvol" {
                    return Err(format!(
                        "datasets file: property {key:?} does not apply to zvol datasets"
                    ));
                }
                d.mountpoint = Some(val);
            }
            "volsize" => d.volsize = Some(val),
            "volblocksize" => {
                d.props.insert(key.to_string(), val);
            }
            "snapshot" => d.snapshot = val == "true",
            "purpose" => {}
            "name" => {}
            "quota" | "compression" | "xattr" | "acltype" | "relatime" | "atime"
            | "primarycache" | "sync" | "readonly" | "canmount" | "refquota" | "reservation" => {
                // An explicitly declared filesystem-only property on a
                // zvol is an operator error: fail closed at parse time
                // instead of failing at `zfs set` during apply.
                if d.kind == "zvol" && FILESYSTEM_ONLY_PROPS.contains(&key) {
                    return Err(format!(
                        "datasets file: property {key:?} does not apply to zvol datasets"
                    ));
                }
                d.props.insert(key.to_string(), val);
            }
            other => return Err(format!("datasets file: unknown key {other:?}")),
        }
    }
    flush(&mut cur, &mut out, &defaults)?;
    Ok(out)
}

pub fn parse_size_bytes(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = if let Some(v) = s.strip_suffix('K') {
        (v, 1024u64)
    } else if let Some(v) = s.strip_suffix('M') {
        (v, 1024u64.pow(2))
    } else if let Some(v) = s.strip_suffix('G') {
        (v, 1024u64.pow(3))
    } else if let Some(v) = s.strip_suffix('T') {
        (v, 1024u64.pow(4))
    } else if let Some(v) = s.strip_suffix('k') {
        (v, 1024u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 1024u64.pow(2))
    } else if let Some(v) = s.strip_suffix('g') {
        (v, 1024u64.pow(3))
    } else if let Some(v) = s.strip_suffix('t') {
        (v, 1024u64.pow(4))
    } else {
        (s, 1u64)
    };
    num.parse::<f64>().ok().map(|n| (n * mult as f64) as u64)
}

/// Effective byte value for quota-like properties (`quota`, `refquota`,
/// `reservation`).
///
/// `zfs get -H -p` reads back bytes (`1099511627776` for `1T`), so a plain
/// string compare against the declaration never matches. `none`, `0`,
/// empty and `-` all mean unlimited (no limit); unlimited compares greater
/// than any limited value and is represented as `u64::MAX`:
/// - limited -> unlimited (removing the limit) is expansion: automatic.
/// - unlimited -> limited (adding a limit) is shrink: destructive Hold.
/// - unlimited vs unlimited (any spelling) is equal: Noop.
pub fn quota_effective_bytes(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() || t == "-" || t.eq_ignore_ascii_case("none") {
        return Some(u64::MAX);
    }
    match parse_size_bytes(t) {
        Some(0) => Some(u64::MAX),
        other => other,
    }
}

/// Alias normalization before comparison.
///
/// Premise: the target line runs an OpenZFS version where these aliases
/// hold (observed on the real machine: `zfs set xattr=sa acltype=posixacl`
/// succeeds but reads back as `on`/`posix` with `source=local`). The two
/// mappings are `acltype`: `posixacl` -> `posix` and `xattr`: `sa` -> `on`.
/// Decision material when the alias does not hold: on that host `zfs set`
/// of the alias spellings followed by `zfs get` reads back literally
/// `sa`/`posixacl`. There the two spellings are distinct settings, so drop
/// this normalization for that line instead of hiding a real drift.
pub fn normalize_prop_value(key: &str, value: &str) -> String {
    match key {
        "acltype" if value == "posixacl" => "posix".to_string(),
        "xattr" if value == "sa" => "on".to_string(),
        _ => value.to_string(),
    }
}

fn desired_props(d: &Desired) -> BTreeMap<String, String> {
    let mut p = BTreeMap::new();
    for (k, v) in &d.props {
        // Defense in depth behind the parse-time filter: no
        // filesystem-only property ever reaches a zvol's plan, even if
        // the declaration ordered `type:` after the property lines.
        if d.kind == "zvol" && FILESYSTEM_ONLY_PROPS.contains(&k.as_str()) {
            continue;
        }
        p.insert(k.clone(), v.clone());
    }
    if d.kind == "zvol" {
        if let Some(v) = &d.volsize {
            p.insert("volsize".to_string(), v.clone());
        }
        return p;
    }
    if let Some(mp) = &d.mountpoint {
        p.insert("mountpoint".to_string(), mp.clone());
    }
    if let Some(v) = &d.volsize {
        p.insert("volsize".to_string(), v.clone());
    }
    p.insert(
        "snapdir".to_string(),
        if d.snapshot { "visible" } else { "hidden" }.to_string(),
    );
    p
}

pub fn build_plan(
    desired: &[Desired],
    current: &BTreeMap<String, Current>,
    decl_sha: &str,
    approval: Option<&Value>,
) -> Result<Plan, String> {
    let mut items: Vec<PlanItem> = Vec::new();
    let desired_names: BTreeSet<&str> = desired.iter().map(|d| d.name.as_str()).collect();

    let classify = |d: &Desired, c: &Current| -> (BTreeMap<String, String>, bool, Option<String>) {
        let props = desired_props(d);
        let mut changes = BTreeMap::new();
        let mut destructive = false;
        let mut hold_reason: Option<String> = None;
        for (k, want) in &props {
            let have_raw = c.props.get(k).cloned().unwrap_or_default();
            // Alias-aware equality first: `posixacl`/`posix` and `sa`/`on`
            // read back under the alias name, so they must not drift.
            if normalize_prop_value(k, want) == normalize_prop_value(k, &have_raw) {
                continue;
            }
            if k == "quota" || k == "refquota" || k == "reservation" {
                // Numeric comparison like volsize: an equal value is not a
                // change at all (otherwise every managed dataset with a
                // size declaration re-holds forever, and an approved
                // adoption never heals — the alpha.16.2 quota Hold).
                // Expansion (want > have) converges automatically; only
                // shrink (want < have) is destructive. For quota/refquota
                // a want below current usage is destructive even when it
                // is an expansion on paper (the apply-time guard re-checks
                // this TOCTOU). Unlimited (`none`/`0`) is larger than any
                // limited value.
                match (
                    quota_effective_bytes(want),
                    quota_effective_bytes(&have_raw),
                ) {
                    (Some(w), Some(h)) if w == h => continue,
                    (Some(w), Some(h)) if w > h => {
                        if (k == "quota" || k == "refquota")
                            && c.used.map(|u| w < u).unwrap_or(false)
                        {
                            destructive = true;
                        }
                        changes.insert(k.clone(), want.clone());
                        continue;
                    }
                    _ => {
                        destructive = true;
                    }
                }
                changes.insert(k.clone(), want.clone());
                continue;
            }
            if k == "volsize" {
                // Numeric comparison: the declaration ("1G") never
                // string-matches `zfs get -p` ("1073741824"). An equal
                // value is not a change at all (otherwise every managed
                // zvol would hold destructively forever, and an approved
                // adoption would never heal — alpha.16.2 tank/k8s).
                // Growth converges automatically (online-safe, never
                // destructive); only shrinkage is destructive (plus the
                // in-use shrink guard at apply).
                match (parse_size_bytes(want), parse_size_bytes(&have_raw)) {
                    (Some(w), Some(h)) if w == h => continue,
                    (Some(w), Some(h)) if w > h => {
                        changes.insert(k.clone(), want.clone());
                        continue;
                    }
                    _ => destructive = true,
                }
            }
            if k == "volblocksize" {
                // Create-time-only property: it can ride `zfs create -o`
                // but never `zfs set` (even the current value is
                // rejected). Compare numerically (declaration "16k" vs
                // `zfs get -p` "16384") so an equal value adds no change;
                // a real drift holds loudly instead of failing at apply.
                let want_b = parse_size_bytes(want);
                let have_b = parse_size_bytes(&have_raw);
                match (want_b, have_b) {
                    (Some(w), Some(h)) if w == h => continue,
                    _ => {
                        hold_reason = Some(
                            "volblocksize is create-time only; recreate the zvol to change it"
                                .to_string(),
                        );
                        changes.insert(k.clone(), want.clone());
                        continue;
                    }
                }
            }
            if DESTRUCTIVE_PROPS.contains(&k.as_str()) || k == "mountpoint" {
                destructive = true;
            } else if !SAFE_PROPS.contains(&k.as_str()) {
                hold_reason = Some(format!("property {k} is not in the safe allowlist"));
            }
            changes.insert(k.clone(), want.clone());
        }
        (changes, destructive, hold_reason)
    };

    // Parent-before-child order (creation ordering E3).
    let mut sorted: Vec<&Desired> = desired.iter().collect();
    sorted.sort_by_key(|d| d.name.matches('/').count());

    for d in sorted {
        let cur = current.get(&d.name);
        let props = desired_props(d);
        match cur {
            None | Some(Current { exists: false, .. }) => {
                let mut changes = props.clone();
                changes.insert(PROVENANCE_PROP.to_string(), "1".to_string());
                items.push(PlanItem {
                    dataset: d.name.clone(),
                    guid: None,
                    action: Action::Create,
                    changes,
                    destructive: false,
                });
            }
            Some(c) => {
                let (changes, mut destructive, hold_reason) = classify(d, c);
                if c.managed.as_deref() != Some("1") {
                    let reason = hold_reason.unwrap_or_else(|| {
                        if c.managed.is_none() {
                            "provenance missing (adoption requires an explicit operator action)"
                                .to_string()
                        } else {
                            "provenance mismatch (adoption requires an explicit operator action)"
                                .to_string()
                        }
                    });
                    // Adoption still computes the exact target changes and
                    // destructive classification, so the digest-bound
                    // approval names what adopting this dataset will do.
                    items.push(PlanItem {
                        dataset: d.name.clone(),
                        guid: c.guid.clone(),
                        action: Action::Hold(reason),
                        changes,
                        destructive,
                    });
                    continue;
                }
                if let Some(reason) = hold_reason {
                    items.push(PlanItem {
                        dataset: d.name.clone(),
                        guid: c.guid.clone(),
                        action: Action::Hold(reason),
                        changes,
                        destructive,
                    });
                    continue;
                }
                if changes.is_empty() {
                    items.push(PlanItem {
                        dataset: d.name.clone(),
                        guid: c.guid.clone(),
                        action: Action::Noop,
                        changes,
                        destructive: false,
                    });
                    continue;
                }
                // Adoption of an unmanaged dataset is destructive when any
                // managed property changes destructively; normal managed
                // destructive changes are held as above.
                if destructive {
                    items.push(PlanItem {
                        dataset: d.name.clone(),
                        guid: c.guid.clone(),
                        action: Action::Hold(
                            "destructive change requires explicit plan-digest approval".to_string(),
                        ),
                        changes,
                        destructive: true,
                    });
                } else {
                    items.push(PlanItem {
                        dataset: d.name.clone(),
                        guid: c.guid.clone(),
                        action: Action::SetProps,
                        changes,
                        destructive: false,
                    });
                }
                let _ = &mut destructive;
            }
        }
    }
    // Disappearance of a previously managed dataset is destructive.
    for (name, c) in current {
        if c.exists && c.managed.as_deref() == Some("1") && !desired_names.contains(name.as_str()) {
            items.push(PlanItem {
                dataset: name.clone(),
                guid: c.guid.clone(),
                action: Action::Hold(
                    "declared dataset disappeared (destructive destroy requires explicit plan-digest approval)"
                        .to_string(),
                ),
                changes: BTreeMap::new(),
                destructive: true,
            });
        }
    }
    items.sort_by(|a, b| a.dataset.cmp(&b.dataset));

    let mut raw_plan = Plan {
        decl_sha: decl_sha.to_string(),
        digest: String::new(),
        items,
    };
    raw_plan.digest = plan_digest(&raw_plan);

    // Approval binding: digest (items + target GUIDs + declaration sha).
    // A declaration change invalidates any prior approval.
    let approved = approval.and_then(|a| {
        if a.get("declaration_sha").and_then(Value::as_str) == Some(decl_sha)
            && a.get("plan_digest").and_then(Value::as_str) == Some(raw_plan.digest.as_str())
        {
            Some(true)
        } else {
            None
        }
    });
    let string_list = |key: &str| -> Vec<String> {
        approval
            .and_then(|a| a.get(key))
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let adopt_list = string_list("adopt");
    let approve_destructive = string_list("approve_destructive");
    if approved.is_some() {
        for item in &mut raw_plan.items {
            let Action::Hold(ref reason) = item.action else {
                continue;
            };
            if reason.contains("disappeared") {
                item.action = Action::Destroy;
            } else if reason.contains("plan-digest approval") {
                item.action = Action::SetProps;
            } else if reason.contains("adoption requires an explicit operator action")
                && adopt_list.iter().any(|d| d == &item.dataset)
            {
                if item.destructive && !approve_destructive.iter().any(|d| d == &item.dataset) {
                    // Double-key requirement: the digest-bound approval
                    // must explicitly name both adoption and destructive
                    // acknowledgement for a destructive adoption.
                    item.action = Action::Hold(format!(
                        "destructive adoption of {} requires both adopt and approve_destructive acknowledgement",
                        item.dataset
                    ));
                    continue;
                }
                let desired_item = desired.iter().find(|d| d.name == item.dataset);
                let mut changes = desired_item.map(desired_props).unwrap_or_default();
                // volblocksize is create-time only: plan-time comparison
                // already held any drift, so an equal value must not be
                // re-set here (`zfs set volblocksize` fails even for the
                // current value).
                changes.remove("volblocksize");
                changes.insert(PROVENANCE_PROP.to_string(), "1".to_string());
                item.changes = changes;
                item.action = Action::SetProps;
            }
        }
    }
    Ok(raw_plan)
}
pub fn plan_digest(plan: &Plan) -> String {
    let mut stream = String::new();
    for item in &plan.items {
        stream.push_str(&format!(
            "{}|{}|{:?}|{:?}|{}|{}\n",
            item.dataset,
            item.guid.clone().unwrap_or_default(),
            item.action,
            item.changes,
            item.destructive,
            plan.decl_sha
        ));
    }
    dxp4800_core::sha256_hex_bytes(stream.as_bytes())
}

/// Real in-use zvol check: a zvol is in use when it appears in a mount or
/// is held open by any process (fd link resolving to /dev/zvol/<dataset>
/// or the corresponding /dev/zd* node). No hardcoded false.
pub fn zvol_in_use_under(dataset: &str, proc_root: &Path) -> bool {
    let dev_alt = format!("/dev/zvol/{dataset}");
    let mountinfo = proc_root.join("self/mountinfo");
    let mounts = proc_root.join("mounts");
    for p in [&mountinfo, &mounts] {
        if let Ok(text) = std::fs::read_to_string(p) {
            for line in text.lines() {
                if line.split_whitespace().any(|f| f == dev_alt) {
                    return true;
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(proc_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let fd_dir = ent.path().join("fd");
            if let Ok(fds) = std::fs::read_dir(fd_dir) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        let s = target.to_string_lossy();
                        if s == dev_alt || s.starts_with("/dev/zd") {
                            // /dev/zdN alone is ambiguous but any open zd
                            // device on a host running this dataset is a
                            // conservative in-use signal.
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn zvol_in_use(dataset: &str, _zfs: &str) -> bool {
    zvol_in_use_under(dataset, Path::new("/proc"))
}

/// Extra runtime guards before applying (F6 quota TOCTOU, G3 pool/key,
/// in-use zvol, running app rename). Returns Err loud; caller holds.
pub fn pre_apply_guard(
    item: &PlanItem,
    current: &Current,
    pool_ok: bool,
    key_loaded: bool,
    zvol_in_use: bool,
) -> Result<(), String> {
    if !pool_ok {
        return Err("pool degraded/not writable; refusing datasets apply".to_string());
    }
    if !key_loaded {
        return Err("encryption key unavailable; refusing datasets apply".to_string());
    }
    if let Some(want) = item.changes.get("volsize")
        && zvol_in_use
        && parse_size_bytes(want) < current.volsize
    {
        return Err("zvol is in use; refusing shrink".to_string());
    }
    // Quota TOCTOU re-check (kept): usage may have grown between plan and
    // apply. Unlimited (`none`/`0`) is larger than any usage, so clearing
    // the limit never trips this guard. refquota gets the same re-check
    // (it caps this dataset's own usage the same way); reservation does
    // not (it guarantees space, it never rejects current usage).
    for key in ["quota", "refquota"] {
        if let Some(want) = item.changes.get(key) {
            let want_b = quota_effective_bytes(want).unwrap_or(u64::MAX);
            if want_b != u64::MAX
                && let Some(used) = current.used
                && want_b < used
            {
                return Err(format!(
                    "{key} {want} is below current usage {used} bytes (re-evaluated at apply)"
                ));
            }
        }
    }
    if item.changes.contains_key("mountpoint") && item.action == Action::Hold(String::new()) {
        return Err("mountpoint rename blocked".to_string());
    }
    Ok(())
}

pub fn approval_path(state_dir: &Path) -> PathBuf {
    state_dir.join("datasets-approval.json")
}

/// Validate an approval record against the declaration/plan digest
/// without consuming it. Consumption happens only at apply time.
pub fn read_approval(path: &Path, decl_sha: &str, digest: &str) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    if val.get("declaration_sha").and_then(Value::as_str) != Some(decl_sha)
        || val.get("plan_digest").and_then(Value::as_str) != Some(digest)
    {
        return None;
    }
    Some(val)
}

/// Consume a one-shot approval at execution time. Removal failure is loud
/// (a consumed approval that cannot be deleted would replay next cycle).
pub fn consume_approval(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "datasets approval {} consumed logically but cannot be removed: {e}",
            path.display()
        )),
    }
}

pub fn read_and_consume_approval(path: &Path, decl_sha: &str, digest: &str) -> Option<Value> {
    let val = read_approval(path, decl_sha, digest)?;
    let _ = consume_approval(path);
    Some(val)
}

fn run_capture_checked(prog: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let out = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {prog} {}: {e}", args.join(" ")))?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn zfs_bin() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_ZFS_BIN").unwrap_or_else(|_| "zfs".to_string())
    } else {
        "zfs".to_string()
    }
}

fn zpool_bin() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_ZPOOL_BIN").unwrap_or_else(|_| "zpool".to_string())
    } else {
        "zpool".to_string()
    }
}

/// Alpha.16.1: parse the `pool:` line from a datasets file (same line
/// subset `site-services/zfs/datasets-apply` consumes).
pub fn parse_pool_name(text: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("pool:") {
            let name = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

/// Alpha.16.1 item 2, third-round item 4: import the declared pool when it
/// is not yet imported, then mount all datasets — ALWAYS, even when the
/// pool was already imported. An imported-but-unmounted pool leaves every
/// declared mountpoint a bare directory (the alpha.14 incident); the old
/// early return trusted a bare `zpool list` hit. Import or mount failure
/// is loud (degraded termination with a named pool, never silent
/// success); a missing pool binary is a hard error.
pub fn ensure_pool_imported_and_mounted(pool: &str) -> Result<(), String> {
    let zpool = zpool_bin();
    let zfs = zfs_bin();
    let (rc, stdout, stderr) = run_capture_checked(&zpool, &["list", "-H", "-o", "name"])?;
    if rc != 0 {
        return Err(format!(
            "cannot list ZFS pools for import check (rc={rc}): {} (pool '{pool}' unverified; refusing blind converge)",
            stderr.trim().chars().take(300).collect::<String>()
        ));
    }
    if !stdout.lines().any(|l| l.trim() == pool) {
        let (rc, _out, stderr) =
            run_capture_checked(&zpool, &["import", "-o", "cachefile=none", pool])?;
        if rc != 0 {
            return Err(format!(
                "cannot import ZFS pool '{pool}' (rc={rc}): {} (datasets-apply would fail with no such pool; import manually with `zpool import {pool}`)",
                stderr.trim().chars().take(300).collect::<String>()
            ));
        }
    }
    // Mount-after-import AND mount-when-already-imported: read-back by
    // action, not by trust. A failed mount pass is loud, never a silent
    // unmounted success.
    let (rc, _out, stderr) = run_capture_checked(&zfs, &["mount", "-a"])?;
    if rc != 0 {
        return Err(format!(
            "pool '{pool}' present but `zfs mount -a` failed (rc={rc}): {} (mounts unverified; refusing blind converge)",
            stderr.trim().chars().take(300).collect::<String>()
        ));
    }
    Ok(())
}

/// Alpha.16.1: build a one-shot adoption approval template for every
/// held adoption item in `plan` (batch adoption path). The digest-bound
/// double key is preserved: destructive adoptions appear in BOTH `adopt`
/// and `approve_destructive`; the operator reviews this file and places it
/// at the approval path to consume it on the next converge.
pub fn adoption_approval_template(plan: &Plan) -> Value {
    let mut adopt: Vec<String> = Vec::new();
    let mut destructive: Vec<String> = Vec::new();
    for item in &plan.items {
        if let Action::Hold(reason) = &item.action
            && reason.contains("adoption requires an explicit operator action")
        {
            adopt.push(item.dataset.clone());
            if item.destructive {
                destructive.push(item.dataset.clone());
            }
        }
    }
    adopt.sort();
    destructive.sort();
    serde_json::json!({
        "declaration_sha": plan.decl_sha,
        "plan_digest": plan.digest,
        "adopt": adopt,
        "approve_destructive": destructive,
    })
}

fn read_current(
    desired: &[Desired],
    zfs: &str,
) -> Result<(BTreeMap<String, Current>, bool, bool), String> {
    let mut current: BTreeMap<String, Current> = BTreeMap::new();
    let (rc, stdout, stderr) = run_capture_checked(zfs, &["list", "-H", "-p", "-o", "name,guid"])?;
    if rc != 0 {
        return Err(format!(
            "zfs list failed (rc={rc}): {}",
            stderr.trim().chars().take(300).collect::<String>()
        ));
    }
    let mut names: Vec<(String, String)> = Vec::new();
    for line in stdout.lines() {
        let mut it = line.split_whitespace();
        if let (Some(n), Some(g)) = (it.next(), it.next()) {
            names.push((n.to_string(), g.to_string()));
        }
    }
    let (rc, managed_stdout, managed_stderr) = run_capture_checked(
        zfs,
        &["get", "-H", "-o", "name,value,source", PROVENANCE_PROP],
    )?;
    if rc != 0 {
        return Err(format!(
            "zfs get provenance failed (rc={rc}): {}",
            managed_stderr.trim().chars().take(300).collect::<String>()
        ));
    }
    let mut managed: BTreeMap<String, Option<String>> = BTreeMap::new();
    for line in managed_stdout.lines() {
        let mut it = line.split_whitespace();
        if let Some(n) = it.next() {
            let v = it.next().unwrap_or("-").to_string();
            let source = it.next().unwrap_or("local").to_string();
            let effective = if v == "-" || source != "local" {
                None
            } else {
                Some(v)
            };
            managed.insert(n.to_string(), effective);
        }
    }
    let mut wanted: BTreeSet<String> = desired.iter().map(|d| d.name.clone()).collect();
    for (n, m) in &managed {
        if m.as_deref() == Some("1") {
            wanted.insert(n.clone());
        }
    }
    for name in wanted {
        let info = names.iter().find(|(n, _)| *n == name);
        let exists = info.is_some();
        let guid = info.map(|(_, g)| g.clone());
        let mut props = BTreeMap::new();
        let mut used = None;
        let mut volsize = None;
        let mut quota = None;
        let mut refquota = None;
        let mut reservation = None;
        let mut kind = "filesystem".to_string();
        if exists {
            for (k, out_key) in [
                ("used", "used"),
                ("volsize", "volsize"),
                ("volblocksize", "volblocksize"),
                ("quota", "quota"),
                ("refquota", "refquota"),
                ("reservation", "reservation"),
                ("compression", "compression"),
                ("xattr", "xattr"),
                ("acltype", "acltype"),
                ("relatime", "relatime"),
                ("atime", "atime"),
                ("primarycache", "primarycache"),
                ("sync", "sync"),
                ("snapdir", "snapdir"),
                ("mountpoint", "mountpoint"),
                ("readonly", "readonly"),
                ("canmount", "canmount"),
            ] {
                let (rc, gout, gerr) =
                    run_capture_checked(zfs, &["get", "-H", "-p", "-o", "value", k, &name])?;
                if rc != 0 {
                    return Err(format!(
                        "zfs get {k} {name} failed (rc={rc}): {}",
                        gerr.trim().chars().take(300).collect::<String>()
                    ));
                }
                let v = gout.trim().to_string();
                if v.is_empty() || v == "-" {
                    continue;
                }
                match out_key {
                    "used" => used = v.parse().ok(),
                    "volsize" => {
                        volsize = v.parse().ok();
                        if volsize.is_some() {
                            kind = "zvol".to_string();
                        }
                        props.insert("volsize".to_string(), v);
                    }
                    "quota" => {
                        quota = v.parse().ok();
                        // Always record the read-back (including "0" =
                        // unlimited) so the numeric comparison sees the
                        // real value instead of an empty have.
                        props.insert("quota".to_string(), v);
                    }
                    "refquota" => {
                        refquota = v.parse().ok();
                        props.insert("refquota".to_string(), v);
                    }
                    "reservation" => {
                        reservation = v.parse().ok();
                        props.insert("reservation".to_string(), v);
                    }
                    _ => {
                        props.insert(out_key.to_string(), v);
                    }
                }
            }
        }
        current.insert(
            name.clone(),
            Current {
                exists,
                guid,
                managed: managed.get(&name).cloned().flatten(),
                used,
                volsize,
                quota,
                refquota,
                reservation,
                kind,
                props,
            },
        );
    }
    let mut pool_ok = true;
    let (rc, pout, perr) = run_capture_checked(&zpool_bin(), &["list", "-H", "-o", "health"])?;
    if rc != 0 {
        return Err(format!(
            "zpool list health failed (rc={rc}): {}",
            perr.trim().chars().take(300).collect::<String>()
        ));
    }
    for line in pout.lines() {
        let h = line.trim();
        if !h.is_empty() && h != "ONLINE" {
            pool_ok = false;
        }
    }
    let mut key_loaded = true;
    let (rc, kout, kerr) =
        run_capture_checked(zfs, &["get", "-H", "-o", "name,value", "keystatus"])?;
    if rc != 0 {
        return Err(format!(
            "zfs get keystatus failed (rc={rc}): {}",
            kerr.trim().chars().take(300).collect::<String>()
        ));
    }
    for line in kout.lines() {
        if line.contains("unavailable") {
            key_loaded = false;
        }
    }
    Ok((current, pool_ok, key_loaded))
}

fn zfs_list_names(zfs: &str, args: &[&str]) -> Result<Vec<String>, String> {
    let (rc, out, err) = run_capture_checked(zfs, args)?;
    if rc != 0 {
        return Err(format!(
            "zfs {} failed (rc={rc}): {}",
            args.join(" "),
            err.trim().chars().take(300).collect::<String>()
        ));
    }
    Ok(out
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect())
}

fn destroy_preflight(zfs: &str, targets: &BTreeSet<String>) -> BTreeMap<String, String> {
    let mut blocked: BTreeMap<String, String> = BTreeMap::new();
    let mut deepest_first: Vec<String> = targets.iter().cloned().collect();
    deepest_first.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| a.cmp(b))
    });
    let mut allowed: BTreeSet<String> = BTreeSet::new();
    for ds in deepest_first {
        let snaps = match zfs_list_names(
            zfs,
            &[
                "list", "-H", "-p", "-o", "name", "-t", "snapshot", "-r", &ds,
            ],
        ) {
            Ok(v) => v,
            Err(e) => {
                blocked.insert(
                    ds.clone(),
                    format!(
                        "destroy preflight could not list snapshots: {e} (held; approval retained, no destroy attempted)"
                    ),
                );
                continue;
            }
        };
        let snaps: Vec<String> = snaps
            .into_iter()
            .filter(|n| n.contains('@') && (n.starts_with(&format!("{ds}@"))))
            .collect();
        if !snaps.is_empty() {
            blocked.insert(
                ds.clone(),
                format!(
                    "snapshot(s) {:?} exist; destructive snapshot removal requires explicit approval (refusing zfs destroy -r)",
                    snaps
                ),
            );
            continue;
        }
        let all = match zfs_list_names(
            zfs,
            &[
                "list",
                "-H",
                "-p",
                "-o",
                "name",
                "-t",
                "filesystem,volume",
                "-r",
                &ds,
            ],
        ) {
            Ok(v) => v,
            Err(e) => {
                blocked.insert(
                    ds.clone(),
                    format!(
                        "destroy preflight could not list descendants: {e} (held; approval retained, no destroy attempted)"
                    ),
                );
                continue;
            }
        };
        let prefix = format!("{ds}/");
        let children: Vec<String> = all
            .into_iter()
            .filter(|n| n.starts_with(&prefix) && n != &ds)
            .collect();
        let unapproved: Vec<String> = children
            .iter()
            .filter(|c| !allowed.contains(*c))
            .cloned()
            .collect();
        if !unapproved.is_empty() {
            blocked.insert(
                ds.clone(),
                format!(
                    "declared/unapproved descendant(s) {:?} would be destroyed by recursive removal (approval names only the plan targets)",
                    unapproved
                ),
            );
            continue;
        }
        allowed.insert(ds);
    }
    blocked
}

/// Persist the current held set so the next read reflects this plan/apply
/// outcome. A plan written fresh with zero Holds must clear a stale file;
/// a hard apply failure must persist the holds known so far instead of
/// leaving the previous run's file behind (alpha.16.4: plan showed
/// Noop+SetProps with no Hold while datasets-held.json still pinned the
/// previous run's hold, freezing preserve on every later render).
fn persist_held_state(
    paths: &crate::converge_support::Paths,
    receipt: &mut serde_json::Map<String, Value>,
    held_datasets: &BTreeSet<String>,
) -> Result<(), String> {
    let held_state = serde_json::json!({
        "datasets": held_datasets.iter().collect::<Vec<_>>(),
        "held": held_datasets.len(),
    });
    let held_path = paths.state_dir.join("datasets-held.json");
    if let Err(e) = dxp4800_core::write_json_sorted(&held_path, &held_state, 0o644) {
        // Never leave a stale held list in place when the new state could
        // not be persisted; fail loud so callers hold all datasets.
        let _ = std::fs::remove_file(&held_path);
        return Err(format!(
            "datasets-held state write failed (stale held state removed): {e}"
        ));
    }
    if !held_datasets.is_empty() {
        receipt.insert(
            "datasets_held".to_string(),
            Value::Array(
                held_datasets
                    .iter()
                    .map(|d| Value::String(d.clone()))
                    .collect(),
            ),
        );
    } else if receipt.contains_key("datasets_held") {
        receipt.remove("datasets_held");
    }
    Ok(())
}

/// Run the integrated datasets phase. Returns held/degraded errors (loud);
/// `Err` is a hard apply failure (stop before app startup).
pub fn converge_datasets(
    paths: &crate::converge_support::Paths,
    user_persist: &Path,
    decl_sha: &str,
    receipt: &mut serde_json::Map<String, Value>,
) -> Result<Vec<String>, String> {
    if !crate::lifecycle::lifecycle_enforced() {
        return Ok(Vec::new());
    }
    let candidates = [
        user_persist.join("zfs/datasets.yaml"),
        user_persist.join("datasets.yaml"),
    ];
    let Some(path) = candidates.iter().find(|p| p.is_file()) else {
        // Clear stale held state: no declaration means nothing is held.
        let held_path = paths.state_dir.join("datasets-held.json");
        if held_path.exists()
            && let Err(e) = std::fs::remove_file(&held_path)
        {
            return Err(format!(
                "cannot clear stale datasets-held state {}: {e}",
                held_path.display()
            ));
        }
        receipt.remove("datasets_held");
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("datasets file unreadable: {e}"))?;
    let desired = parse_desired(&text)?;
    // Alpha.16.1 item 2: an unimported pool must be imported (then mounted)
    // here, before any plan/read, so an unattended boot reaches mounts and
    // convergence. Import failure is loud degraded, never silent success.
    if let Some(pool) = parse_pool_name(&text)
        && let Err(e) = ensure_pool_imported_and_mounted(&pool)
    {
        // The plan below is still written Hold-free, but nothing applied:
        // persist the plan's own Holds (if any) so a stale file from an
        // older run cannot pin preserve after the import recovers.
        let plan_holds: BTreeSet<String> = build_plan(
            &desired,
            &read_current(&desired, &zfs_bin())
                .map(|(c, _, _)| c)
                .unwrap_or_default(),
            decl_sha,
            None,
        )
        .map(|p| {
            p.items
                .iter()
                .filter(|i| matches!(i.action, Action::Hold(_)))
                .map(|i| i.dataset.clone())
                .collect()
        })
        .unwrap_or_default();
        if let Err(we) = persist_held_state(paths, receipt, &plan_holds) {
            crate::converge_support::err(&we);
            return Err(we);
        }
        crate::converge_support::err(&e);
        crate::converge_support::note(receipt, &e);
        return Ok(vec![e]);
    }
    let zfs = zfs_bin();
    let (current, _pool_ok, _key_loaded) = read_current(&desired, &zfs)?;
    let approval_file = approval_path(&paths.state_dir);
    let pre = build_plan(&desired, &current, decl_sha, None)?;
    let approval = read_approval(&approval_file, decl_sha, &pre.digest);
    let plan = build_plan(&desired, &current, decl_sha, approval.as_ref())?;
    let approved_datasets: BTreeSet<String> = if approval.is_some() {
        pre.items
            .iter()
            .zip(plan.items.iter())
            .filter(|(before, after)| {
                matches!(before.action, Action::Hold(_))
                    && !matches!(after.action, Action::Hold(_))
                    && !matches!(after.action, Action::Noop)
            })
            .map(|(_, after)| after.dataset.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    // Persist the current plan for operator review/inspection.
    let plan_val = serde_json::to_value(&plan).map_err(|e| e.to_string())?;
    let _ = dxp4800_core::write_json_sorted(
        &paths.state_dir.join("datasets-plan.json"),
        &plan_val,
        0o644,
    );
    crate::converge_support::note(
        receipt,
        &format!(
            "datasets plan digest {} ({} item(s))",
            plan.digest,
            plan.items.len()
        ),
    );

    let mut held: Vec<String> = Vec::new();
    let mut held_datasets: BTreeSet<String> = BTreeSet::new();
    let record_hold = |held: &mut Vec<String>,
                       held_datasets: &mut BTreeSet<String>,
                       receipt: &mut serde_json::Map<String, Value>,
                       dataset: &str,
                       msg: String| {
        crate::converge_support::err(&msg);
        crate::converge_support::note(receipt, &msg);
        held_datasets.insert(dataset.to_string());
        held.push(msg);
    };
    // Destructive preflight: only plan-approved Destroy targets may be
    // removed, non-recursively. Any live snapshot or descendant that is not
    // itself an allowed approved target holds the destroy (and its parent)
    // loudly instead of zfs destroy -r wiping out-of-scope datasets.
    let destroy_targets: BTreeSet<String> = plan
        .items
        .iter()
        .filter(|i| matches!(i.action, Action::Destroy))
        .map(|i| i.dataset.clone())
        .collect();
    let blocked_destroy = if destroy_targets.is_empty() {
        BTreeMap::new()
    } else {
        destroy_preflight(&zfs, &destroy_targets)
    };
    // Apply order: destroys deepest-first (approved children before their
    // approved parent; no -r), then creates/sets parent-before-child.
    let mut apply_order: Vec<&PlanItem> = plan.items.iter().collect();
    apply_order.sort_by(|a, b| {
        let ad = matches!(a.action, Action::Destroy);
        let bd = matches!(b.action, Action::Destroy);
        match (ad, bd) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (true, true) => b
                .dataset
                .matches('/')
                .count()
                .cmp(&a.dataset.matches('/').count())
                .then_with(|| a.dataset.cmp(&b.dataset)),
            (false, false) => a.dataset.cmp(&b.dataset),
        }
    });
    for item in apply_order {
        if matches!(item.action, Action::Hold(_)) {
            let reason = match &item.action {
                Action::Hold(r) => r.clone(),
                _ => unreachable!(),
            };
            let msg = format!("datasets held: {} ({reason})", item.dataset);
            record_hold(&mut held, &mut held_datasets, receipt, &item.dataset, msg);
            continue;
        }
        if item.action == Action::Noop {
            continue;
        }
        if item.action == Action::Destroy
            && let Some(reason) = blocked_destroy.get(&item.dataset)
        {
            let msg = format!("datasets held: {} ({reason})", item.dataset);
            record_hold(&mut held, &mut held_datasets, receipt, &item.dataset, msg);
            continue;
        }
        let (fresh, fresh_pool_ok, fresh_key_loaded) = read_current(&desired, &zfs)?;
        let cur = fresh.get(&item.dataset).cloned().unwrap_or_default();
        if item.action != Action::Create {
            match (&item.guid, &cur.guid) {
                (Some(want), Some(have)) if want == have => {}
                (None, _) => {}
                _ => {
                    let msg = format!(
                        "datasets held: {} (GUID changed since plan: planned {:?}, now {:?}; re-plan required)",
                        item.dataset, item.guid, cur.guid
                    );
                    record_hold(&mut held, &mut held_datasets, receipt, &item.dataset, msg);
                    continue;
                }
            }
        } else if cur.exists {
            let msg = format!(
                "datasets held: {} (created concurrently since plan; re-plan required)",
                item.dataset
            );
            record_hold(&mut held, &mut held_datasets, receipt, &item.dataset, msg);
            continue;
        }
        let in_use = if item.changes.contains_key("volsize") {
            zvol_in_use(&item.dataset, &zfs)
        } else {
            false
        };
        if let Err(e) = pre_apply_guard(item, &cur, fresh_pool_ok, fresh_key_loaded, in_use) {
            let msg = format!("datasets held: {} ({e})", item.dataset);
            record_hold(&mut held, &mut held_datasets, receipt, &item.dataset, msg);
            continue;
        }
        match item.action {
            Action::Destroy => {
                if !cur.exists {
                    let msg = format!(
                        "zfs destroy target {} disappeared between plan and apply (re-plan required; approval not consumed)",
                        item.dataset
                    );
                    held_datasets.insert(item.dataset.clone());
                    held.push(format!("datasets held: {} ({msg})", item.dataset));
                    persist_held_state(paths, receipt, &held_datasets)?;
                    return Err(msg);
                }
                // Non-recursive destroy only: preflight proved this target
                // has no snapshot/unapproved descendant, and approved child
                // targets were already destroyed deepest-first.
                let (rc, _out, stderr) = run_capture_checked(&zfs, &["destroy", &item.dataset])?;
                if rc != 0 {
                    let msg = format!("zfs destroy failed for {}: {stderr}", item.dataset);
                    held_datasets.insert(item.dataset.clone());
                    held.push(format!("datasets held: {} ({msg})", item.dataset));
                    persist_held_state(paths, receipt, &held_datasets)?;
                    return Err(msg);
                }
            }
            Action::Create => {
                let mut args: Vec<String> = vec!["create".to_string()];
                if item.changes.contains_key("volsize") {
                    if let Some(v) = item.changes.get("volsize") {
                        args.push("-V".to_string());
                        args.push(v.clone());
                    }
                } else {
                    args.push("-p".to_string());
                }
                for (k, v) in &item.changes {
                    if k == "volsize" {
                        continue;
                    }
                    args.push("-o".to_string());
                    args.push(format!("{k}={v}"));
                }
                args.push(item.dataset.clone());
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                let (rc, _out, stderr) = run_capture_checked(&zfs, &argv)?;
                if rc != 0 {
                    let msg = format!("zfs create failed for {}: {stderr}", item.dataset);
                    held_datasets.insert(item.dataset.clone());
                    held.push(format!("datasets held: {} ({msg})", item.dataset));
                    persist_held_state(paths, receipt, &held_datasets)?;
                    return Err(msg);
                }
                let (rc, _out, stderr) = run_capture_checked(
                    &zfs,
                    &["set", &format!("{PROVENANCE_PROP}=1"), &item.dataset],
                )?;
                if rc != 0 {
                    let msg = format!("cannot set provenance on {}: {stderr}", item.dataset);
                    held_datasets.insert(item.dataset.clone());
                    held.push(format!("datasets held: {} ({msg})", item.dataset));
                    persist_held_state(paths, receipt, &held_datasets)?;
                    return Err(msg);
                }
            }
            Action::SetProps => {
                let mut args: Vec<String> = vec!["set".to_string()];
                for (k, v) in &item.changes {
                    args.push(format!("{k}={v}"));
                }
                args.push(item.dataset.clone());
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                let (rc, _out, stderr) = run_capture_checked(&zfs, &argv)?;
                if rc != 0 {
                    let msg = format!("zfs set failed for {}: {stderr}", item.dataset);
                    held_datasets.insert(item.dataset.clone());
                    held.push(format!("datasets held: {} ({msg})", item.dataset));
                    persist_held_state(paths, receipt, &held_datasets)?;
                    return Err(msg);
                }
            }
            Action::Noop | Action::Hold(_) => {}
        }
    }
    // One-shot approval is consumed only after the ENTIRE plan applied
    // successfully with no remaining held items (a failed or partial apply
    // keeps the approval).
    if approval.is_some() && !approved_datasets.is_empty() && held.is_empty() {
        consume_approval(&approval_file)?;
    }
    persist_held_state(paths, receipt, &held_datasets)?;
    Ok(held)
}
