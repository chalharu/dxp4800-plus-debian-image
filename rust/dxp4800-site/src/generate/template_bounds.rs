//! Contract template destination/source confinement.
//!
//! Destinations must stay in contract-owned generation namespaces (the
//! renderer/entry/quadlet/secret surfaces are off limits), and sources must
//! canonicalize inside the contract bundle. Split out of `generate.rs` to
//! keep the renderer module's responsibility surface bounded.

use super::validate_generation_rel_path;

/// Generation namespaces owned by the renderer itself (or by another
/// security-sensitive surface such as entry/nftables, quadlets, secrets,
/// keys, timers/services). A contract template must never be able to
/// overwrite any of these.
fn reserved_template_dest(rel: &str) -> bool {
    const RESERVED_PREFIXES: &[&str] = &[
        "quadlets/",
        "secrets/",
        "entry/",
        "nftables/",
        "haproxy/",
        "network/",
        "timers/",
        "services/",
        "advertise/",
        "keys/",
        "notify/",
        "userdb/",
        "gate/",
        "defaults/",
        "modprobe/",
        "deadman/",
        "contracts/",
    ];
    const RESERVED_EXACT: &[&str] = &[
        "generation.json",
        "apps-manifest.json",
        "secret-owners.json",
        "hostname",
        "timezone",
        "datasets",
        "mountpoints",
    ];
    RESERVED_EXACT.contains(&rel)
        || RESERVED_PREFIXES
            .iter()
            .any(|p| rel == p.trim_end_matches('/') || rel.starts_with(p))
}

pub(super) fn validate_template_dest(app: &str, dest: &str) -> Result<(), String> {
    validate_generation_rel_path(dest).map_err(|e| format!("apps[{app}]: template dest {e}"))?;
    if reserved_template_dest(dest) {
        return Err(format!(
            "apps[{app}]: template dest {dest:?} targets a reserved generation namespace (quadlets/secrets/entry/nftables/haproxy/network/timers/services/advertise/keys/notify/userdb/gate/defaults/modprobe/deadman/contracts are renderer-owned)"
        ));
    }
    let own_prefix = format!("{app}/");
    if !dest.starts_with(&own_prefix) || dest.len() == own_prefix.len() {
        return Err(format!(
            "apps[{app}]: template dest {dest:?} is outside this app's own generation namespace (must be under {own_prefix:?}; cross-app destinations are forbidden)"
        ));
    }
    Ok(())
}

pub(super) fn validate_template_source(
    contract: &crate::app_contract::Contract,
    app_name: &str,
    source: &str,
) -> Result<std::path::PathBuf, String> {
    validate_generation_rel_path(source)
        .map_err(|e| format!("apps[{app_name}]: template source {e}"))?;
    let bundle = contract.bundle_dir.as_ref().ok_or_else(|| {
        format!(
            "apps[{app_name}]: template source {source:?} has no contract bundle directory to confine reads"
        )
    })?;
    let bundle_canon = std::fs::canonicalize(bundle).map_err(|e| {
        format!(
            "apps[{app_name}]: contract bundle {} unreadable for template confinement: {e}",
            bundle.display()
        )
    })?;
    let source_path = bundle_canon.join(source);
    let source_canon = std::fs::canonicalize(&source_path).map_err(|e| {
        format!(
            "apps[{app_name}]: contract template {} unreadable: {e}",
            source_path.display()
        )
    })?;
    if !source_canon.starts_with(&bundle_canon) {
        return Err(format!(
            "apps[{app_name}]: template source {source:?} resolves outside the contract bundle ({})",
            source_canon.display()
        ));
    }
    Ok(source_canon)
}

#[cfg(test)]
mod tests {
    use super::super::render_templates;
    use crate::app_contract::Contract;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-tmpl-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn contract_with(root: &Path, templates: serde_json::Value) -> Contract {
        Contract {
            decl: json!({"templates": templates}),
            bundle_dir: Some(root.join("bundle")),
            source: "test".into(),
        }
    }

    #[test]
    fn template_dest_reserved_namespaces_and_source_escape_are_rejected() {
        let root = temp_root("bounds");
        let bundle = root.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("shares.conf.tmpl"), "ok = configured\n").unwrap();
        let mut params = BTreeMap::new();
        params.insert("VALUE".to_string(), json!("x"));
        let ok_contract = contract_with(
            &root,
            json!([{"source": "shares.conf.tmpl", "dest": "appx/dxp4800-shares.conf"}]),
        );
        let rendered = render_templates(&ok_contract, "appx", &params).unwrap();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0].0, "appx/dxp4800-shares.conf");
        for dest in [
            "quadlets/dxp4800-net.network",
            "secrets/appx.env",
            "entry/plan.json",
            "nftables/dxp4800-entry.nft",
            "haproxy/haproxy.cfg",
            "network/10-site.network",
            "timers/x.timer",
            "services/x.env",
            "advertise/vip/x",
            "keys/siteadmin",
            "notify/config.json",
            "userdb/x.user",
            "gate/zfs-pools.conf",
            "defaults/dxp4800-zram",
            "modprobe/x.conf",
            "deadman/healthchecks-url",
            "generation.json",
            "apps-manifest.json",
            "secret-owners.json",
            "hostname",
            "timezone",
        ] {
            let c = contract_with(&root, json!([{"source": "shares.conf.tmpl", "dest": dest}]));
            let err = render_templates(&c, "appx", &params)
                .expect_err(&format!("reserved template dest {dest} accepted"));
            assert!(
                err.contains("reserved generation namespace"),
                "{dest}: {err}"
            );
        }
        // Source traversal/absolute is rejected by relative-path validation.
        for src in ["../outside", "/etc/passwd", "sub/../../outside"] {
            let c = contract_with(
                &root,
                json!([{"source": src, "dest": "appx/dxp4800-shares.conf"}]),
            );
            let err = render_templates(&c, "appx", &params)
                .expect_err(&format!("unsafe template source {src} accepted"));
            assert!(err.contains("template source"), "{src}: {err}");
        }
        // Symlink inside bundle resolving outside the bundle is rejected.
        let outside = root.join("outside.conf");
        std::fs::write(&outside, "outside-secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, bundle.join("escape.conf")).unwrap();
        let c = contract_with(
            &root,
            json!([{"source": "escape.conf", "dest": "appx/dxp4800-shares.conf"}]),
        );
        let err = render_templates(&c, "appx", &params)
            .expect_err("bundle-escaping template source accepted");
        assert!(
            err.contains("resolves outside the contract bundle"),
            "{err}"
        );
        // Cross-app destination (even a non-reserved one) is rejected:
        // template output must stay inside the app's own namespace.
        let c = contract_with(
            &root,
            json!([{"source": "shares.conf.tmpl", "dest": "other-app/steal.conf"}]),
        );
        let err = render_templates(&c, "appx", &params)
            .expect_err("other-app template destination accepted");
        assert!(
            err.contains("outside this app's own generation namespace"),
            "{err}"
        );
        // Bare app prefix without a file component is rejected too.
        let c = contract_with(
            &root,
            json!([{"source": "shares.conf.tmpl", "dest": "appx/"}]),
        );
        assert!(render_templates(&c, "appx", &params).is_err());
        // Duplicate destinations within one contract render are rejected
        // loudly (no silent overwrite / cross-template collision).
        let c = contract_with(
            &root,
            json!([
                {"source": "shares.conf.tmpl", "dest": "appx/same.conf"},
                {"source": "shares.conf.tmpl", "dest": "appx/same.conf"}
            ]),
        );
        let err = render_templates(&c, "appx", &params)
            .expect_err("duplicate template destination accepted");
        assert!(err.contains("duplicate template dest"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
