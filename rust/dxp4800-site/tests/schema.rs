//! Unit tests for the site schema, ported from `tests/test-site-schema.py`.
//!
//! Needle-assertions mirror the Python suite exactly.

use serde_json::{Value, json};

use dxp4800_site::schema;
use dxp4800_site::yaml::load_yaml_no_dup;

const DIGEST: &str = "ghcr.io/chalharu/dxp4800-smart@sha256:aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9";

fn valid_doc() -> Value {
    serde_json::from_str(&format!(r#"{{
        "schema_version": 1,
        "pause": false,
        "system": {{
            "hostname": "nas102",
            "timezone": "Asia/Tokyo",
            "admin": {{"user": "siteadmin", "ssh_key_ref": "admin.pub"}},
            "network": {{"interfaces": {{"enp6s0": {{"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}}}},
            "zfs_arc_max": 8589934592,
            "zram_size_mb": 8192
        }},
        "storage": {{"pools": ["tank"], "mountpoints": ["/mnt/tank"]}},
        "base_image": {{"release": "v0.1.0-alpha.13"}},
        "healthchecks_url": "https://hc-ping.com/00000000-0000-0000-0000-000000000000",
        "reboot_policy": "manual",
        "fetch": {{"repo": "example/dxp4800-plus-homelab", "ref": "main", "on_calendar": "hourly", "installation_id": 42}},
        "apps": [{{"name": "smart", "image": "{DIGEST}", "enabled": true}}],
        "maintenance": {{
            "disk": {{"on_calendar": "daily", "on_boot": true, "warn_pending": 16, "warn_reallocated": 8, "warn_uncorrectable": 1}},
            "scrub": {{"on_calendar": "Sun *-*-1..7 02:00:00"}},
            "backup": {{"on_calendar": "daily"}},
            "tempmon": {{"interval": "5min", "drive_warn_c": 50, "cpu_warn_c": 85}},
            "fan_min_rpm": 0
        }},
        "notify": {{"secrets_ref": "secrets/notify.sops.yaml"}},
        "prune": {{"disk_pressure_threshold_percent": 85}}
    }}"#)).unwrap()
}

fn assert_valid(doc: &Value) {
    let errors = schema::validate(doc);
    assert!(errors.is_empty(), "expected clean, got {errors:?}");
}

fn assert_invalid(doc: &Value, needle: &str) {
    let errors = schema::validate(doc);
    assert!(
        !errors.is_empty(),
        "expected failure containing {needle:?}, got clean"
    );
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "expected {needle:?} in {errors:?}"
    );
}

#[test]
fn valid_doc_passes() {
    assert_eq!(schema::validate(&valid_doc()), Vec::<String>::new());
}

#[test]
fn unknown_top_level_key_rejected() {
    let mut doc = valid_doc();
    doc["surprise"] = json!(1);
    assert_invalid(&doc, "unknown key");
}

#[test]
fn missing_top_level_key_rejected() {
    let mut doc = valid_doc();
    doc.as_object_mut().unwrap().remove("apps");
    assert_invalid(&doc, "missing key");
}

#[test]
fn unknown_nested_key_rejected() {
    let mut doc = valid_doc();
    doc["system"]["bogus"] = json!(1);
    assert_invalid(&doc, "system: unknown key");
}

#[test]
fn bad_schema_version() {
    let mut doc = valid_doc();
    doc["schema_version"] = json!(2);
    assert_invalid(&doc, "schema_version");
}

#[test]
fn bad_hostname() {
    for bad in ["NAS102", "-lead", &"toolong".repeat(10), "under_score"] {
        let mut doc = valid_doc();
        doc["system"]["hostname"] = json!(bad);
        assert_invalid(&doc, "system.hostname");
    }
}

#[test]
fn bad_timezone() {
    let mut doc = valid_doc();
    doc["system"]["timezone"] = json!("not-a-zone");
    assert_invalid(&doc, "system.timezone");
}

#[test]
fn bad_ifname_rejected() {
    let mut doc = valid_doc();
    doc["system"]["network"]["interfaces"]["bad name!"] = json!({"dhcp": true});
    assert_invalid(&doc, "bad interface name");
}

#[test]
fn glob_ifname_accepted() {
    let mut doc = valid_doc();
    doc["system"]["network"]["interfaces"] = json!({"en*": {"dhcp": true}});
    assert_eq!(schema::validate(&doc), Vec::<String>::new());
}

#[test]
fn empty_pools_accepted() {
    let mut doc = valid_doc();
    doc["storage"]["pools"] = json!([]);
    assert_eq!(schema::validate(&doc), Vec::<String>::new());
}

#[test]
fn zfs_data_refs_accepted() {
    let mut doc = valid_doc();
    doc["storage"]["datasets_ref"] = json!("zfs/datasets.yaml");
    doc["storage"]["snapshot_policy_ref"] = json!("zfs/snapshot-policy.yaml");
    assert_valid(&doc);
}

#[test]
fn root_data_refs_deprecated_but_accepted() {
    let mut doc = valid_doc();
    doc["storage"]["datasets_ref"] = json!("datasets.yaml");
    assert_valid(&doc);
    let mut doc = valid_doc();
    doc["storage"]["snapshot_policy_ref"] = json!("snapshot-policy.yaml");
    assert_valid(&doc);
}

#[test]
fn absolute_ssh_key_ref_rejected() {
    let mut doc = valid_doc();
    doc["system"]["admin"]["ssh_key_ref"] = json!("/etc/passwd");
    assert_invalid(&doc, "ssh_key_ref");
}

#[test]
fn traversal_ssh_key_ref_rejected() {
    let mut doc = valid_doc();
    doc["system"]["admin"]["ssh_key_ref"] = json!("../escape.pub");
    assert_invalid(&doc, "ssh_key_ref");
}

#[test]
fn dhcp_and_address_conflict() {
    let mut doc = valid_doc();
    doc["system"]["network"]["interfaces"]["enp6s0"]["dhcp"] = json!(true);
    assert_invalid(&doc, "conflict");
}

#[test]
fn neither_dhcp_nor_address() {
    let mut doc = valid_doc();
    doc["system"]["network"]["interfaces"]["enp6s0"]
        .as_object_mut()
        .unwrap()
        .remove("address");
    assert_invalid(&doc, "need dhcp");
}

#[test]
fn bad_cidr() {
    let mut doc = valid_doc();
    doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = json!("999.1.1.1/24");
    assert_invalid(&doc, "bad CIDR");
}

#[test]
fn bad_release() {
    let mut doc = valid_doc();
    doc["base_image"]["release"] = json!("0.1.0-alpha.13");
    assert_invalid(&doc, "base_image.release");
}

#[test]
fn non_ghcr_image_rejected() {
    let mut doc = valid_doc();
    doc["apps"][0]["image"] = json!("localhost/dxp4800-smart:1");
    assert_invalid(&doc, "apps[0].image");
}

#[test]
fn placeholder_digest_rejected() {
    let mut doc = valid_doc();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-smart@sha256:{}",
        "0".repeat(64)
    ));
    assert_invalid(&doc, "placeholder digest");
}

#[test]
fn placeholder_digest_allowed_when_disabled() {
    let mut doc = valid_doc();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-smart@sha256:{}",
        "0".repeat(64)
    ));
    doc["apps"][0]["enabled"] = json!(false);
    assert_valid(&doc);
}

#[test]
fn placeholder_digest_rejected_when_enabling() {
    let mut doc = valid_doc();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-smart@sha256:{}",
        "0".repeat(64)
    ));
    doc["apps"][0]["enabled"] = json!(true);
    assert_invalid(&doc, "placeholder digest");
}

#[test]
fn unknown_app_without_contract_fails_loud() {
    let mut doc = valid_doc();
    doc["apps"][0]["name"] = json!("cryptominer");
    assert_invalid(&doc, "contract");
}

#[test]
fn duplicate_app_rejected() {
    let mut doc = valid_doc();
    let first = doc["apps"][0].clone();
    doc["apps"].as_array_mut().unwrap().push(first);
    assert_invalid(&doc, "duplicate app");
}

#[test]
fn removed_keys_rejected() {
    for (key, val) in [
        ("network", json!("none")),
        ("devices", json!(["/dev/disk/by-id/ata-*"])),
        ("capabilities", json!(["SYS_RAWIO"])),
        ("config", json!({"volume": "/:/host:ro"})),
    ] {
        let mut doc = valid_doc();
        doc["apps"][0][key] = val;
        assert_invalid(&doc, "declaration-fixed");
    }
}

#[test]
fn plaintext_secrets_ref_rejected() {
    let mut doc = valid_doc();
    doc["notify"]["secrets_ref"] = json!("secrets/notify.env");
    assert_invalid(&doc, "secrets_ref");
}

#[test]
fn bad_reboot_policy() {
    let mut doc = valid_doc();
    doc["reboot_policy"] = json!("sometimes");
    assert_invalid(&doc, "reboot_policy");
}

#[test]
fn bad_prune_threshold() {
    let mut doc = valid_doc();
    doc["prune"]["disk_pressure_threshold_percent"] = json!(100);
    assert_invalid(&doc, "prune");
}

#[test]
fn non_map_top_level() {
    assert!(!schema::validate(&json!(["nope"])).is_empty());
}

#[test]
fn pause_must_be_bool() {
    let mut doc = valid_doc();
    doc["pause"] = json!("yes");
    assert_invalid(&doc, "pause");
}

#[test]
fn duplicate_keys_rejected() {
    let text = "a: 1\na: 2\n";
    let err = load_yaml_no_dup(text).expect_err("duplicate keys must fail");
    assert!(err.contains("duplicate key"), "unexpected: {err}");
}

#[test]
fn nested_duplicate_keys_rejected() {
    let text = "system:\n  hostname: a\n  hostname: b\n";
    let err = load_yaml_no_dup(text).expect_err("nested duplicate must fail");
    assert!(err.contains("duplicate key"), "unexpected: {err}");
}

#[test]
fn alias_cannot_bypass_unknown_key_rejection() {
    let text = "schema_version: 1\nsystem: &sys\n  hostname: a\nalso: *sys\n";
    let doc = load_yaml_no_dup(text).expect("alias resolves");
    assert_eq!(
        doc["also"]["hostname"], "a",
        "alias must resolve to the anchor"
    );
    assert_invalid(&doc, "unknown key");
}

#[test]
fn merge_key_cannot_bypass_duplicate_key_rejection() {
    let text = "system: &base\n  hostname: a\nsystem:\n  <<: *base\n  hostname: b\n";
    let err = load_yaml_no_dup(text).expect_err("merge-generated duplicate must fail");
    assert!(err.contains("duplicate key"), "unexpected: {err}");
}

#[test]
fn scalar_type_coercion_is_rejected() {
    let mut doc = valid_doc();
    doc["system"]["zfs_arc_max"] = json!("8589934592");
    assert_invalid(&doc, "zfs_arc_max");
    let mut doc = valid_doc();
    doc["system"]["zram_size_mb"] = json!(true);
    assert_invalid(&doc, "zram_size_mb");
    let mut doc = valid_doc();
    doc["base_image"]["release"] = json!(13);
    assert_invalid(&doc, "release");
}

#[test]
fn example_file_is_shape_valid_with_placeholder_digests_only() {
    // Ports the static-gate example check (was: python yaml.safe_load +
    // site_schema.validate on config/site.yaml.example): the shipped
    // example must validate except for its by-design placeholder
    // digests, and must carry at least one (the gate asserts both
    // directions so the example can neither rot nor silently deploy).
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/site.yaml.example"
    );
    let text = std::fs::read_to_string(path).expect("example file readable");
    let doc = load_yaml_no_dup(&text).expect("example parses without duplicate keys");
    let errs = schema::validate(&doc);
    assert!(!errs.is_empty(), "example must carry placeholder digests");
    assert!(
        errs.iter().all(|e| e.contains("placeholder digest")),
        "example has non-placeholder errors: {errs:?}"
    );
}

#[test]
fn dummy_app_is_contract_defined_without_site_or_base_changes() {
    // Contract separation acceptance: a brand-new app is declared by its
    // image contract only; the site schema has no app-name allowlist.
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-contract-dummy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("dxp4800-dummy.app.yaml"),
        r#"contract_schema: 1
app: dummy
version: 1.0.0-p0
image: ghcr.io/example/dxp4800-dummy:1.0.0-p0
model: service
user: 1901
capabilities_max: []
network:
  allow: [none]
  default: none
devices:
  patterns: []
volumes: []
ports: []
params:
  - name: greeting
    type: string
    default: hello
    pattern: "^[a-z]+$"
smoke: {run: "--version", expect: "dummy"}
healthcheck: none
"#,
    )
    .unwrap();
    let store = dxp4800_site::app_contract::ContractStore::local(&dir);
    let digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let mut doc = valid_doc();
    doc["apps"] = json!([{
        "name": "dummy",
        "image": format!("ghcr.io/example/dxp4800-dummy@{digest}"),
        "enabled": true,
        "params": {"greeting": "hi"}
    }]);
    assert_eq!(
        schema::validate_with_store(&doc, &store),
        Vec::<String>::new()
    );
    doc["apps"][0]["params"]["greeting"] = json!("OUT OF RANGE");
    let errs = schema::validate_with_store(&doc, &store);
    assert!(errs.iter().any(|e| e.contains("outside")), "{errs:?}");
    // Unknown contract schema version is a loud failure.
    std::fs::write(
        dir.join("dxp4800-dummy.app.yaml"),
        "contract_schema: 999\napp: dummy\nmodel: service\nuser: 1\nnetwork: {allow: [none], default: none}\nparams: []\n",
    )
    .unwrap();
    let store_bad = dxp4800_site::app_contract::ContractStore::local(&dir);
    let errs = schema::validate_with_store(&doc, &store_bad);
    assert!(
        errs.iter()
            .any(|e| e.contains("unsupported contract schema version")),
        "{errs:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bootstrap_validation_keeps_unknown_keys_as_loud_warnings() {
    let mut doc = valid_doc();
    doc["future_top"] = json!({"x": 1});
    doc["apps"][0]["future_field"] = json!(true);
    let (errors, warnings) = schema::validate_bootstrap(&doc);
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("future_top") && w.contains("preserved")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("future_field") && w.contains("preserved")),
        "{warnings:?}"
    );
    // Bootstrap subset failure still fails closed.
    let mut bad = valid_doc();
    bad["base_image"]["release"] = json!("not-a-tag");
    let (errors, _) = schema::validate_bootstrap(&bad);
    assert!(errors.iter().any(|e| e.contains("base_image.release")));
}

#[test]
fn nas85_contract_container_names_are_recognised_by_exact_prefix() {
    use dxp4800_site::app_contract::is_contract_container_name;
    assert!(is_contract_container_name("dxp4800-contract-123-0"));
    assert!(is_contract_container_name("dxp4800-contract-999-42"));
    assert!(!is_contract_container_name("dxp4800-app-samba-abcdef12"));
    assert!(!is_contract_container_name("dxp4800-contractor-1"));
    assert!(!is_contract_container_name(""));
}

#[test]
fn nas85_injected_stale_contract_container_is_reaped() {
    // NAS-85 acceptance: inject a residual dxp4800-contract-* container
    // (as a crashed read would leave) and prove the next convergence
    // entry point (reap_stale_contract_containers, called at the top of
    // load_contract_from_image) collects it while leaving app
    // containers alone.
    use dxp4800_site::app_contract::reap_stale_contract_containers;
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-nas85-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("containers.txt");
    std::fs::write(
        &state,
        "dxp4800-contract-4242-7\ndxp4800-app-samba-abcdef12\n",
    )
    .unwrap();
    let fake = dir.join("podman");
    std::fs::write(
        &fake,
        format!(
            "#!/usr/bin/env bash\nset -euo pipefail\nstate={state:?}\nif [[ \"$1\" == \"ps\" ]]; then\n  cat \"$state\"\n  exit 0\nfi\nif [[ \"$1\" == \"rm\" ]]; then\n  name=\"${{@: -1}}\"\n  grep -vxF \"$name\" \"$state\" > \"$state.tmp\" || true\n  mv \"$state.tmp\" \"$state\"\n  exit 0\nfi\necho \"unexpected: $*\" >&2\nexit 99\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    let old_podman = std::env::var("DXP4800_PODMAN").ok();
    unsafe {
        std::env::set_var("DXP4800_ALLOW_ENV", "1");
        std::env::set_var("DXP4800_PODMAN", &fake);
    }
    let reaped = reap_stale_contract_containers();
    if let Some(v) = old_allow {
        unsafe { std::env::set_var("DXP4800_ALLOW_ENV", v) };
    } else {
        unsafe { std::env::remove_var("DXP4800_ALLOW_ENV") };
    }
    if let Some(v) = old_podman {
        unsafe { std::env::set_var("DXP4800_PODMAN", v) };
    } else {
        unsafe { std::env::remove_var("DXP4800_PODMAN") };
    }
    assert_eq!(reaped, 1, "exactly the stale contract container is reaped");
    let rest = std::fs::read_to_string(&state).unwrap();
    assert!(
        rest.contains("dxp4800-app-samba-abcdef12"),
        "app containers are never reaped: {rest:?}"
    );
    assert!(
        !rest.contains("dxp4800-contract-"),
        "no contract residual remains: {rest:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn thirty_three_consecutive_comment_lines_parse_with_explicit_budget() {
    let mut text = String::new();
    for i in 0..33 {
        text.push_str(&format!("# comment line {i}\n"));
    }
    text.push_str("schema_version: 1\npause: false\n");
    let doc = load_yaml_no_dup(&text).expect("33 consecutive comments are valid");
    assert_eq!(doc["schema_version"], json!(1));
    assert_eq!(doc["pause"], json!(false));
}
