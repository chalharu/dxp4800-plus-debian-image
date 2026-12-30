//! Alpha.16.1 acceptance regression tests (public repo, no secrets).
//!
//! Each test fails on the alpha.16 behavior and passes after the fix:
//! 1. declaration forward compatibility (healthchecks_ref staging),
//! 2. boot-time pool import (unimported -> imported + mounted, loud fail),
//! 3. batch adoption template (double key preserved),
//! 4. sops heartbeat (ref resolves, plaintext rejected, value never logged).

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

use dxp4800_site::schema;

// Process-global stub-bin env vars (SOPS_BIN/DXP4800_ZPOOL_BIN/...) are
// shared by every thread in this test binary: serialize the mutating
// cells, exactly like ENV_LOCK in converge.rs, or a failing stub from a
// sibling test leaks into a success-path cell (flaky
// `imported_pool_is_still_mounted_not_trusted` failure in CI).
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn valid_doc() -> Value {
    serde_json::from_str(r#"{"schema_version":1,"pause":false,"system":{"hostname":"nas102","timezone":"Asia/Tokyo","admin":{"user":"siteadmin","ssh_key_ref":"admin.pub"},"network":{"interfaces":{"enp6s0":{"address":"203.0.113.12/24","gateway":"203.0.113.1","dns":["203.0.113.1"]}}},"zfs_arc_max":2147483648,"zram_size_mb":4096},"storage":{"pools":["tank"],"mountpoints":["/mnt/tank"]},"base_image":{"release":"v0.1.0-alpha.13"},"healthchecks_url":"https://hc-ping.com/00000000-0000-0000-0000-000000000000","reboot_policy":"manual","fetch":{"repo":"example/dxp4800-plus-homelab","ref":"main","on_calendar":"hourly","installation_id":42},"apps":[],"maintenance":{"disk":{"on_calendar":"daily","on_boot":true,"warn_pending":16,"warn_reallocated":8,"warn_uncorrectable":1},"scrub":{"on_calendar":"Sun *-*-1..7 02:00:00"},"backup":{"on_calendar":"daily"},"tempmon":{"interval":"5min","drive_warn_c":50,"cpu_warn_c":85},"fan_min_rpm":0},"notify":{"secrets_ref":"secrets/notify.sops.yaml"},"prune":{"disk_pressure_threshold_percent":85}}"#).unwrap()
}

// --- Item 4 (schema): plaintext is abolished, placeholder is transitional ---

#[test]
fn plaintext_healthchecks_url_is_rejected_loudly() {
    let mut doc = valid_doc();
    doc["healthchecks_url"] = json!("https://hc-ping.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    let errors = schema::validate(&doc);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("plaintext") && e.contains("healthchecks_ref")),
        "real plaintext URL must fail loudly with sops pointer, got {errors:?}"
    );
}

#[test]
fn placeholder_healthchecks_url_is_accepted_as_unset() {
    let errors = schema::validate(&valid_doc());
    assert!(
        errors.is_empty(),
        "placeholder must stay bootable, got {errors:?}"
    );
}

#[test]
fn healthchecks_ref_is_accepted_and_validated() {
    let mut doc = valid_doc();
    doc.as_object_mut().unwrap().remove("healthchecks_url");
    doc["healthchecks_ref"] = json!("secrets/hc.sops.yaml");
    let errors = schema::validate(&doc);
    assert!(
        errors.is_empty(),
        "valid sops ref must pass, got {errors:?}"
    );

    let mut bad = valid_doc();
    bad.as_object_mut().unwrap().remove("healthchecks_url");
    bad["healthchecks_ref"] = json!("secrets/nested/hc.sops.yaml");
    let errors = schema::validate(&bad);
    assert!(
        errors.iter().any(|e| e.contains("healthchecks_ref")),
        "nested ref must fail, got {errors:?}"
    );

    let mut both = valid_doc();
    both["healthchecks_ref"] = json!("secrets/hc.sops.yaml");
    both["healthchecks_url"] = json!("https://hc-ping.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    let errors = schema::validate(&both);
    assert!(
        errors.iter().any(|e| e.contains("plaintext")),
        "plaintext + ref mix must fail, got {errors:?}"
    );
}

// --- Item 1 (fetch bootstrap): new ref stages, plaintext fails ---

#[test]
fn bootstrap_stages_healthchecks_ref_and_rejects_plaintext() {
    let mut staged = valid_doc();
    staged.as_object_mut().unwrap().remove("healthchecks_url");
    staged["healthchecks_ref"] = json!("secrets/hc.sops.yaml");
    let (errors, _) = schema::validate_bootstrap(&staged);
    assert!(errors.is_empty(), "new sops ref must stage, got {errors:?}");

    let mut bad = valid_doc();
    bad["healthchecks_url"] = json!("https://hc-ping.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    let (errors, _) = schema::validate_bootstrap(&bad);
    assert!(
        errors.iter().any(|e| e.contains("plaintext")),
        "real plaintext must not stage, got {errors:?}"
    );

    let (errors, warnings) = schema::validate_bootstrap(&valid_doc());
    assert!(errors.is_empty(), "placeholder must stage, got {errors:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("placeholder") || w.contains("deprecated")),
        "placeholder must warn, got {warnings:?}"
    );
}

// --- Item 4 (generate): sops envelope resolves, value never logged ---

/// NAS-91: the committed dispatcher every integration-test stub executes
/// through (same shape as converge.rs `write_stub` and the lib unit
/// tests' `crate::test_stub`). Never exec a freshly-written file
/// (ETXTBSY flake): per-test behavior lives in the sibling `<name>.body`
/// DATA file, which is written but never executed.
fn stub_dispatcher() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dxp4800-stub-dispatch.sh")
}

fn write_exec_stub(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let mut body_path = path.as_os_str().to_owned();
    body_path.push(".body");
    std::fs::write(std::path::Path::new(&body_path), body).unwrap();
    let _ = std::fs::remove_file(&path);
    std::os::unix::fs::symlink(stub_dispatcher(), &path).unwrap();
    path
}

fn write_fake_sops(dir: &std::path::Path, dotenv: &str) -> PathBuf {
    let out = dir.join("dotenv.out");
    std::fs::write(&out, dotenv).unwrap();
    write_exec_stub(
        dir,
        "sops",
        &format!("#!/bin/sh\ncat \"{}\"\n", out.display()),
    )
}

#[test]
fn deadman_resolves_from_sops_ref_and_rejects_plaintext() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("alpha161-hc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let url = "https://hc-ping.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let fake = write_fake_sops(&dir, &format!("HEALTHCHECKS_URL={url}\n"));
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    unsafe { std::env::set_var("SOPS_BIN", &fake) };

    let mut doc = valid_doc();
    doc.as_object_mut().unwrap().remove("healthchecks_url");
    doc["healthchecks_ref"] = json!("secrets/hc.sops.yaml");
    let files = dxp4800_site::generate::gen_deadman(&doc, dir.to_str().unwrap()).unwrap();
    let (content, mode) = files.get("deadman/healthchecks-url").unwrap();
    assert_eq!(String::from_utf8_lossy(content), format!("{url}\n"));
    assert_eq!(*mode & 0o777, 0o600);

    // Plaintext must fail without echoing the URL value.
    let mut bad = valid_doc();
    bad["healthchecks_url"] = json!(url);
    let err = dxp4800_site::generate::gen_deadman(&bad, dir.to_str().unwrap())
        .expect_err("plaintext must fail");
    assert!(
        err.contains("healthchecks_ref"),
        "must point at sops, got {err}"
    );
    assert!(!err.contains("aaaaaaaa"), "URL value must not be logged");

    // Placeholder/omission disables the heartbeat (no file, no error).
    let files = dxp4800_site::generate::gen_deadman(&valid_doc(), dir.to_str().unwrap()).unwrap();
    assert!(files.is_empty(), "placeholder must disable heartbeat");
    let mut omitted = valid_doc();
    omitted.as_object_mut().unwrap().remove("healthchecks_url");
    let files = dxp4800_site::generate::gen_deadman(&omitted, dir.to_str().unwrap()).unwrap();
    assert!(files.is_empty(), "omission must disable heartbeat");

    unsafe { std::env::remove_var("SOPS_BIN") };
    let _ = std::fs::remove_dir_all(&dir);
}

// --- Item 3 (fetch failure): stale refusal names the transport ---

#[test]
fn stale_base_error_names_fetch_failure() {
    let with_fetch =
        dxp4800_site::converge::stale_base_error("v0.1.0-alpha.15", "v0.1.0-alpha.16", true);
    assert!(
        with_fetch.contains("boot-time fetch failed"),
        "must name the failed fetch, got {with_fetch}"
    );
    assert!(
        with_fetch.contains("downgrade still refused"),
        "must keep the refusal, got {with_fetch}"
    );
    let without_fetch =
        dxp4800_site::converge::stale_base_error("v0.1.0-alpha.15", "v0.1.0-alpha.16", false);
    assert!(
        without_fetch.contains("downgrade rejected") && !without_fetch.contains("fetch failed"),
        "clean stale state keeps the classic refusal, got {without_fetch}"
    );
}

#[test]
fn fetch_failed_marker_path_lives_under_run_dir() {
    let marker = dxp4800_site::converge::fetch_failed_marker(std::path::Path::new("/run"));
    assert_eq!(
        marker,
        std::path::PathBuf::from("/run/dxp4800/site-fetch-failed")
    );
}

// --- Item 2 (pool import): unattended import + mount, loud failure ---

fn write_fake_zpool(dir: &std::path::Path, listed: &str, import_rc: i32) -> PathBuf {
    let out = dir.join("zpool-list.out");
    std::fs::write(&out, listed).unwrap();
    write_exec_stub(
        dir,
        "zpool",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = \"list\" ]; then cat \"{out}\"; exit 0; fi\nif [ \"$1\" = \"import\" ]; then echo fake-import \"$@\" >> \"{log}\"; exit {rc}; fi\nexit 0\n",
            out = out.display(),
            log = dir.join("calls.log").display(),
            rc = import_rc,
        ),
    )
}

fn write_fake_zfs(dir: &std::path::Path, rc: i32) -> PathBuf {
    write_exec_stub(
        dir,
        "zfs",
        &format!(
            "#!/bin/sh\necho fake-zfs \"$@\" >> \"{log}\"\nexit {rc}\n",
            log = dir.join("calls.log").display(),
            rc = rc
        ),
    )
}

#[test]
fn unimported_pool_is_imported_and_mounted() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("alpha161-pool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zp = write_fake_zpool(&dir, "", 0);
    let zf = write_fake_zfs(&dir, 0);
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    unsafe { std::env::set_var("DXP4800_ZPOOL_BIN", &zp) };
    unsafe { std::env::set_var("DXP4800_ZFS_BIN", &zf) };

    dxp4800_site::datasets::ensure_pool_imported_and_mounted("tank")
        .expect("unimported pool must be imported");
    let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
    assert!(
        log.contains("fake-import"),
        "must attempt import, got {log}"
    );
    assert!(
        log.contains("fake-zfs mount -a"),
        "must mount after import, got {log}"
    );

    unsafe { std::env::remove_var("DXP4800_ZPOOL_BIN") };
    unsafe { std::env::remove_var("DXP4800_ZFS_BIN") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn imported_pool_is_still_mounted_not_trusted() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Third-round item 4: an already-imported pool used to return Ok
    // without mounting. Now mount -a runs even when the import is
    // skipped — and must not attempt a redundant import.
    let dir = std::env::temp_dir().join(format!("alpha161-poolimp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zp = write_fake_zpool(&dir, "tank\n", 0);
    let zf = write_fake_zfs(&dir, 0);
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    unsafe { std::env::set_var("DXP4800_ZPOOL_BIN", &zp) };
    unsafe { std::env::set_var("DXP4800_ZFS_BIN", &zf) };

    dxp4800_site::datasets::ensure_pool_imported_and_mounted("tank")
        .expect("imported pool must still be mounted");
    let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
    assert!(
        !log.contains("fake-import"),
        "must not re-import an imported pool, got {log}"
    );
    assert!(
        log.contains("fake-zfs mount -a"),
        "must mount even when already imported, got {log}"
    );

    unsafe { std::env::remove_var("DXP4800_ZPOOL_BIN") };
    unsafe { std::env::remove_var("DXP4800_ZFS_BIN") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mount_failure_is_loud_even_when_imported() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("alpha161-mntfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zp = write_fake_zpool(&dir, "tank\n", 0);
    let zf = write_fake_zfs(&dir, 1);
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    unsafe { std::env::set_var("DXP4800_ZPOOL_BIN", &zp) };
    unsafe { std::env::set_var("DXP4800_ZFS_BIN", &zf) };

    let err = dxp4800_site::datasets::ensure_pool_imported_and_mounted("tank")
        .expect_err("failed mount must be loud");
    assert!(err.contains("tank"), "must name the pool, got {err}");
    assert!(err.contains("mount"), "must say mount, got {err}");

    unsafe { std::env::remove_var("DXP4800_ZPOOL_BIN") };
    unsafe { std::env::remove_var("DXP4800_ZFS_BIN") };
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_failure_is_loud_and_names_the_pool() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("alpha161-poolfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zp = write_fake_zpool(&dir, "", 1);
    let zf = write_fake_zfs(&dir, 0);
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    unsafe { std::env::set_var("DXP4800_ZPOOL_BIN", &zp) };
    unsafe { std::env::set_var("DXP4800_ZFS_BIN", &zf) };

    let err = dxp4800_site::datasets::ensure_pool_imported_and_mounted("tank")
        .expect_err("failed import must be loud");
    assert!(err.contains("tank"), "must name the pool, got {err}");
    assert!(err.contains("import"), "must say import, got {err}");

    unsafe { std::env::remove_var("DXP4800_ZPOOL_BIN") };
    unsafe { std::env::remove_var("DXP4800_ZFS_BIN") };
    let _ = std::fs::remove_dir_all(&dir);
}

// --- Item 3 (adoption): batch template keeps the double key ---

#[test]
fn adoption_template_batches_all_held_adoptions_with_double_key() {
    use dxp4800_site::datasets::{Action, Plan, PlanItem, adoption_approval_template};
    let mut changes = BTreeMap::new();
    changes.insert("mountpoint".to_string(), "/mnt/tank/share".to_string());
    let plan = Plan {
        decl_sha: "abc".to_string(),
        digest: String::new(),
        items: vec![
            PlanItem {
                dataset: "tank/share".to_string(),
                guid: Some("g1".to_string()),
                action: Action::Hold(
                    "provenance missing (adoption requires an explicit operator action)"
                        .to_string(),
                ),
                changes: changes.clone(),
                destructive: false,
            },
            PlanItem {
                dataset: "tank/k8s".to_string(),
                guid: Some("g2".to_string()),
                action: Action::Hold(
                    "provenance missing (adoption requires an explicit operator action)"
                        .to_string(),
                ),
                changes: changes.clone(),
                destructive: true,
            },
        ],
    };
    let mut plan = plan;
    plan.digest = dxp4800_site::datasets::plan_digest(&plan);
    let template = adoption_approval_template(&plan);
    let adopt = template.get("adopt").and_then(Value::as_array).unwrap();
    assert_eq!(adopt.len(), 2, "batch must cover every held adoption");
    let destructive = template
        .get("approve_destructive")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(
        destructive.len(),
        1,
        "double key keeps destructive separate"
    );
    assert_eq!(destructive[0], json!("tank/k8s"));
    assert_eq!(
        template.get("plan_digest").unwrap().as_str().unwrap(),
        plan.digest
    );
}
