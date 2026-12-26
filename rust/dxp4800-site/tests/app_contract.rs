//! Negative tests for the app-image contract, ported from
//! `tests/test-app-contract.py`.
//!
//! Each case MUST be rejected by validation: unknown params,
//! out-of-range values, declaration-fixed structural keys, device glob
//! bypass, path traversal, repo swaps, plaintext secrets, stubs.

use serde_json::{Value, json};

use dxp4800_site::schema;

const DIGEST_SMART: &str = "ghcr.io/chalharu/dxp4800-smart@sha256:aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9";
const DIGEST_SAMBA: &str = "ghcr.io/chalharu/dxp4800-samba@sha256:bb7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9";

fn digest_borg() -> String {
    DIGEST_SMART.replace("smart", "borg")
}

fn base_apps() -> Vec<Value> {
    vec![
        json!({"name": "smart", "image": DIGEST_SMART, "enabled": true}),
        json!({
            "name": "borg",
            "image": digest_borg(),
            "enabled": true,
            "params": {"source_dirs": ["/mnt/tank/backup-src", "/mnt/tank/containers-data"]},
        }),
    ]
}

fn doc_with(apps: Vec<Value>) -> Value {
    let apps_json: Vec<Value> = apps;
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
        "fetch": {{"repo": "example/dxp4800-plus-homelab", "ref": "main", "on_calendar": "hourly", "installation_id": 12345678}},
        "apps": {apps},
        "maintenance": {{
            "disk": {{"on_calendar": "daily", "on_boot": true, "warn_pending": 16, "warn_reallocated": 8, "warn_uncorrectable": 1}},
            "scrub": {{"on_calendar": "Sun *-*-1..7 02:00:00"}},
            "backup": {{"on_calendar": "daily"}},
            "tempmon": {{"interval": "5min", "drive_warn_c": 50, "cpu_warn_c": 85}},
            "fan_min_rpm": 0
        }},
        "notify": {{"secrets_ref": "secrets/notify.sops.yaml"}},
        "prune": {{"disk_pressure_threshold_percent": 85}}
    }}"#, apps = serde_json::to_string(&apps_json).unwrap())).unwrap()
}

fn assert_rejected(apps: Vec<Value>, needle: &str) {
    let errors = schema::validate(&doc_with(apps));
    assert!(
        !errors.is_empty(),
        "expected rejection with {needle:?}, got clean"
    );
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "expected {needle:?} in {errors:?}"
    );
}

#[test]
fn raw_volume_string_rejected() {
    let mut apps = base_apps();
    apps[0]["config"] = json!({"volume": "/:/host:rw"});
    assert_rejected(apps, "declaration-fixed");
}

#[test]
fn capabilities_over_max_rejected() {
    let mut apps = base_apps();
    apps[0]["capabilities"] = json!(["SYS_RAWIO", "SYS_ADMIN", "NET_ADMIN"]);
    assert_rejected(apps, "declaration-fixed");
}

#[test]
fn devices_glob_bypass_rejected() {
    for evil in ["*", "/dev/../etc/passwd"] {
        let mut apps = base_apps();
        apps[0]["devices"] = json!([evil]);
        assert_rejected(apps, "declaration-fixed");
    }
}

#[test]
fn unknown_param_rejected() {
    let mut apps = base_apps();
    apps[1]["params"] = json!({"exec": "/bin/sh"});
    assert_rejected(apps, "unknown param");
}

#[test]
fn out_of_range_param_rejected() {
    let mut apps = base_apps();
    apps[1]["params"] = json!({"source_dirs": ["/etc/passwd"]});
    assert_rejected(apps, "outside");
}

#[test]
fn plaintext_secret_rejected() {
    let mut apps = base_apps();
    apps[1]["params"] = json!({
        "source_dirs": ["/mnt/tank/backup-src"],
        "repokey": "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----",
    });
    assert_rejected(apps, "unknown param");
}

#[test]
fn secret_sounding_param_name_rejected() {
    let apps = vec![
        json!({"name": "smart", "image": DIGEST_SMART, "enabled": true}),
        json!({
            "name": "samba",
            "image": DIGEST_SAMBA,
            "enabled": true,
            "params": {
                "realm": "HOME.ARPA",
                "domain": "HOME",
                "server_fqdn": "nas.home.arpa",
                "suffix": "dc=home,dc=arpa",
                "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
                "ldap_sync_interval": 60,
                "keytab_host_dir": "/mnt/tank/appdata/krb5",
                "ntlm_auth": "disabled",
                "state_host_path": "/mnt/tank/appdata/samba",
                "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
                "public_guest_path": "/mnt/share",
                "public_group": format!("ghp_{}", "A".repeat(30)),
                "tm_host_path": "/mnt/tank/timemachine",
                "tm_guest_path": "/mnt/timemachine",
                "tm_user": "tm-user",
                "tm_max_size": "1024G",
            },
        }),
    ];
    assert_rejected(apps, "key material");
}

#[test]
fn valid_contract_passes() {
    assert_eq!(
        schema::validate(&doc_with(base_apps())),
        Vec::<String>::new()
    );
}

#[test]
fn path_traversal_rejected() {
    for evil in [
        "/mnt/../etc",
        "/mnt/tank/../../persist/secrets",
        "/mnt/tank/backup-src/../..",
    ] {
        let mut apps = base_apps();
        apps[1]["params"] = json!({"source_dirs": [evil]});
        assert_rejected(apps, "must not contain '..'");
    }
    let apps = vec![
        json!({"name": "smart", "image": DIGEST_SMART, "enabled": true}),
        json!({
            "name": "samba",
            "image": DIGEST_SAMBA,
            "enabled": true,
            "params": {
                "realm": "HOME.ARPA",
                "domain": "HOME",
                "server_fqdn": "nas.home.arpa",
                "suffix": "dc=home,dc=arpa",
                "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
                "ldap_sync_interval": 60,
                "keytab_host_dir": "/mnt/tank/appdata/krb5",
                "ntlm_auth": "disabled",
                "state_host_path": "/mnt/tank/appdata/samba",
                "public_host_path": "/mnt/tank/../../etc",
                "public_guest_path": "/mnt/share",
                "public_group": "share-users",
                "tm_host_path": "/mnt/tank/timemachine",
                "tm_guest_path": "/mnt/timemachine",
                "tm_user": "tm-user",
                "tm_max_size": "1024G",
            },
        }),
    ];
    assert_rejected(apps, "must not contain '..'");
}

#[test]
fn image_repo_swap_rejected() {
    let mut apps = base_apps();
    apps[0]["image"] = json!(digest_borg());
    assert_rejected(apps, "repo must be");
    let mut apps = base_apps();
    apps[0]["image"] = json!(format!(
        "ghcr.io/attacker/dxp4800-smart@sha256:{}",
        "aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9"
    ));
    assert_rejected(apps, "repo must be");
}

const DIGEST_VGW: &str = "ghcr.io/chalharu/dxp4800-versitygw@sha256:aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9";

fn versitygw_valid_params() -> Value {
    json!({
        "s3_fqdn": "s3.home.arpa",
        "region": "us-east-1",
        "data_host_path": "/mnt/tank/s3",
        "state_host_path": "/mnt/tank/appdata/versitygw",
        "le_host_dir": "/mnt/tank/appdata/tls-le",
    })
}

fn versitygw_app(params: Value) -> Value {
    json!({"name": "versitygw", "image": DIGEST_VGW, "enabled": true, "params": params})
}

#[test]
fn versitygw_valid_contract_passes() {
    let mut apps = base_apps();
    apps.push(versitygw_app(versitygw_valid_params()));
    assert_eq!(schema::validate(&doc_with(apps)), Vec::<String>::new());
}

#[test]
fn versitygw_endpoint_outside_zone_rejected() {
    // s3_fqdn must be an FQDN; a bare label fails closed here instead of
    // producing a bundle whose SAN no client will accept.
    let mut params = versitygw_valid_params();
    params["s3_fqdn"] = json!("not-a-fqdn");
    let mut apps = base_apps();
    apps.push(versitygw_app(params));
    assert_rejected(apps, "outside");
}

#[test]
fn versitygw_plaintext_credential_rejected() {
    // Root credentials must arrive via the secrets file, never as
    // declaration params: neither name is a declared param, so either
    // fails closed as unknown (the generic secret-sounding rule is a
    // second layer for declared names).
    for evil in ["ROOT_ACCESS_KEY_ID", "ROOT_SECRET_ACCESS_KEY"] {
        let mut params = versitygw_valid_params();
        params[evil] = json!("0123456789abcdef-plaintext");
        let mut apps = base_apps();
        apps.push(versitygw_app(params));
        assert_rejected(apps, "unknown param");
    }
}

#[test]
fn lego_multi_service_contract_passes() {
    // NAS-19: the lego declaration issues one bundle per service; both
    // the ldap-only and the ldap+versitygw shapes validate.
    for services in [json!(["ldap"]), json!(["ldap", "versitygw"])] {
        let mut params = lego_valid_params();
        params["services"] = services;
        let mut apps = base_apps();
        apps.push(lego_app(params));
        assert_eq!(schema::validate(&doc_with(apps)), Vec::<String>::new());
    }
}

const DIGEST_LEGO: &str = "ghcr.io/chalharu/dxp4800-lego@sha256:aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9";

fn lego_valid_params() -> Value {
    json!({
        "primary_fqdn": "nas.home.arpa",
        "short_host": "nas",
        "dns_zone": "home.arpa",
        "services": ["ldap"],
        "acme_email": "admin@home.arpa",
        "acme_server": "https://acme-v02.api.letsencrypt.org/directory",
        "state_host_path": "/mnt/tank/appdata/lego",
        "output_host_dir": "/mnt/tank/appdata/tls-le",
    })
}

fn lego_app(params: Value) -> Value {
    json!({"name": "lego", "image": DIGEST_LEGO, "enabled": true, "params": params})
}

#[test]
fn lego_valid_contract_passes() {
    let mut apps = base_apps();
    apps.push(lego_app(lego_valid_params()));
    assert_eq!(schema::validate(&doc_with(apps)), Vec::<String>::new());
}

#[test]
fn lego_test_knobs_rejected() {
    // The CI-only test path (Pebble endpoint, trust bundle, exec
    // provider, resolvers) must not be expressible from site.yaml:
    // none of these names is a declared param, so each fails closed
    // as an unknown param (review-3 negative gate).
    for evil in [
        "dns_provider",
        "le_ca_bundle",
        "le_resolvers",
        "dns_exec_path",
        "acme_server_override",
    ] {
        let mut params = lego_valid_params();
        params[evil] = json!("e2e-test-value");
        let mut apps = base_apps();
        apps.push(lego_app(params));
        assert_rejected(apps, "unknown param");
    }
}

#[test]
fn lego_pebble_server_url_rejected() {
    // The test ACME endpoint carries a port (:14000); the declared
    // acme_server pattern admits portless https URLs only (staging
    // pre-flight stays allowed), so a Pebble URL fails closed here
    // instead of reaching the test path from site.yaml.
    for evil in ["https://127.0.0.1:14000/dir", "https://pebble:14000/dir"] {
        let mut params = lego_valid_params();
        params["acme_server"] = json!(evil);
        let mut apps = base_apps();
        apps.push(lego_app(params));
        assert_rejected(apps, "outside");
    }
}
