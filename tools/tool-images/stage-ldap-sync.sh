#!/usr/bin/env bash
# Rust syncrepl subscription client staging for the samba image build.
#
# The crate sources are staged from the locked rust/ workspace into the
# build context (tools/tool-images/rust-ldap-sync/) and compiled in-image
# by the Containerfile's rust-builder stage with the pinned
# rustup/toolchain pair — the same provenance pattern as the
# lego/versitygw wrappers. No host cargo is needed, and a missing stage
# dir fails loud instead of shipping a samba image without its
# subscription client.
#
# Shared by tools/build-tool-images.sh (app-images + samba cells) and
# tools/pebble/run-e2e.sh (which builds the samba image from the same
# context and must stage first too). Both callers define REPO_ROOT and
# IMG_DIR with identical semantics before sourcing this file.
# shellcheck disable=SC2317

# stage_ldap_sync_sources: populate ${IMG_DIR}/rust-ldap-sync from rust/.
stage_ldap_sync_sources() {
    local dest="${IMG_DIR}/rust-ldap-sync"
    rm -rf "${dest}"
    mkdir -p "${dest}"
    cp "${REPO_ROOT}/rust/Cargo.toml" "${REPO_ROOT}/rust/Cargo.lock" "${dest}/" \
        || { echo "error: cannot stage the LDAP sync workspace manifests" >&2; return 1; }
    # The workspace manifest names every member crate, so cargo refuses
    # a partial checkout: stage every member manifest for workspace
    # resolution plus the full LDAP sync sources (the only member the
    # image builds — unrelated crates stay manifest-only so their
    # changes never bust the builder layer cache).
    for member in "${REPO_ROOT}"/rust/dx*; do
        [[ -f "${member}/Cargo.toml" ]] || continue
        [[ "$(basename "${member}")" == "dxp4800-ldap-sync" ]] && continue
        mkdir -p "${dest}/$(basename "${member}")/src"
        cp "${member}/Cargo.toml" "${dest}/$(basename "${member}")/" \
            || { echo "error: cannot stage LDAP sync manifest ${member}" >&2; return 1; }
        # Workspace-resolution ballast: cargo rejects a member with no
        # targets, but these members are never built in-image (the only
        # build target is -p dxp4800-ldap-sync, which has no path deps).
        printf '// Workspace-resolution stub: never built in this image.\n' \
            > "${dest}/$(basename "${member}")/src/lib.rs"
    done
    rm -rf "${dest}/dxp4800-ldap-sync"
    cp -r "${REPO_ROOT}/rust/dxp4800-ldap-sync" "${dest}/" \
        || { echo "error: cannot stage LDAP sync crate sources" >&2; return 1; }
    test -f "${dest}/dxp4800-ldap-sync/Cargo.toml" \
        || { echo "error: LDAP sync crate missing from ${dest}" >&2; return 1; }
    echo "==> staged LDAP sync sources in ${dest}"
}
