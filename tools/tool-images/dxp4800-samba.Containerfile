# Standalone Samba member server + file shares, on Debian forky-slim.
#
# Authentication: the site's Heimdal KDC is a separate app.
# This image is NOT an AD DC: `security = user`, `server role =
# standalone server`, `kerberos method = dedicated keytab`. It validates
# cifs/<fqdn> service tickets from the mounted keytab; there is no LDAP,
# AD DNS zone, SYSVOL or GPO. NTLM is disabled by default.
#
# Version: Debian forky packages Samba 4.25.4 (trixie has 4.22.11). The
# Samba suite is pinned exactly. python3-samba is deliberately NOT
# installed (it is only a Recommends): the member server does not use
# samba-tool, so this image carries no Python interpreter.
#
# No KDC binaries here (review3 item-3): krb5-kdc/krb5-admin-server live
# only in dxp4800-kdc.Containerfile. This image consumes the KDC-exported
# keytab via the read-only mount /etc/samba/keytab/nas.keytab and never
# provisions a realm itself. The production distribution path
# (KDC export -> shared keytab_host_dir -> :ro mount -> run_member) is
# proven by the two-container pod smoke in tools/build-tool-images.sh,
# not by an in-image ktadd.
#
# Least privilege (measured, review-1 item-9):
#   - NET_BIND_SERVICE: 139/445 and mDNS 5353 are privileged ports.
#   - SETUID/SETGID: smbd switches to each share user's uid/gid. Without
#     them smbd aborts at startup (proved with capsh --drop).
#   - CHOWN: groupadd/useradd write /etc/gshadow (measured: without it
#     account reconciliation fails with "failure while writing changes").
#   - DAC_OVERRIDE: root reads the 0600 KDC-owned samba.env (review-7:
#     without it the pod smoke fails loud — root with a dropped
#     DAC_OVERRIDE cannot read 1733-owned 0600).
#   - Discovery moved to the separate discovery app (alpha.16): no
#     discovery daemons and no NET_ADMIN in this image.
#   SYS_ADMIN/NET_RAW/FOWNER are NOT granted: dropping them
#   still passed Kerberos login + share read/write with fruit and
#   streams_xattr (capsh reproduction). The image runs as root because
#   smbd exits 1 when started as a non-root uid even with
#   SETUID/SETGID (measured); the DS-0002 waiver is path-scoped to this
#   file in .trivyignore.yaml.
# Shadow is KEPT here (not multi-staged away): the samba package
# itself Depends on passwd, and the entrypoint reconciles Unix
# accounts from the LDAP ledger at runtime (groupadd/useradd/usermod/
# userdel in ensure_unix_accounts_from_ldap, measured against the
# standalone configuration — not build-time only). Removing the
# binaries would break share-user provisioning, so the waiver path is
# a version pin instead: passwd 1:4.20.5-1 carries the DSA-6714-1 fix
# (CVE-2026-150246), installable on this base with no other upgrades
# (all of its dependencies are satisfied by the pinned base layer).
# The trivy scan proves the waiver removal; if the archive supersedes
# this pin the build fails loud and the pin is reviewed, exactly like
# the samba suite pin above it.

# Stage 1 (rust-builder): compile the syncrepl subscription client
# (dxp4800-ldap-sync, a real Cargo crate with crates.io dependencies).
# build-tool-images.sh stages the locked workspace
# (tools/tool-images/rust-ldap-sync/) into the build context; the
# lockfile pins every dependency exactly, so the build resolves
# byte-identically to the lint job's `cargo build --locked`. Unit
# tests run here — a test failure fails the image build, never the
# smoke (the lego/versitygw wrapper pattern). Builder toolchain only
# (never ships); pins match the wrapper stages, bumped together.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS rust-builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# gcc alone is not enough with --no-install-recommends (the crt
# objects and libc dev symlinks come from libc6-dev, which gcc only
# recommends): without it the link fails with missing Scrt1.o.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gcc \
        libc6-dev \
    && rm -rf /var/lib/apt/lists/*
# Pinned rustup + toolchain (immutable upstream archives, never a
# floating `stable`): bump both pins together, never one alone.
RUN RUSTUP_VERSION="1.28.2" \
    && RUSTUP_SHA256="20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && printf '%s  /tmp/rustup-init\n' "${RUSTUP_SHA256}" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain "1.100.1" \
    && rm -f /tmp/rustup-init
ENV PATH="/root/.cargo/bin:${PATH}"
WORKDIR /tmp/ldap-sync
COPY rust-ldap-sync/ ./
# Green here or no image: unit tests first, then the release binary —
# the only artifact carried into the runtime stage.
RUN cargo test --locked -p dxp4800-ldap-sync \
    && cargo build --locked --release -p dxp4800-ldap-sync \
    && cp target/release/dxp4800-ldap-sync /tmp/fetched-ldap-sync

FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        samba=2:4.25.4+dfsg-1 \
        samba-common-bin=2:4.25.4+dfsg-1 \
        ctdb=2:4.25.4+dfsg-1 \
        smbclient=2:4.25.4+dfsg-1 \
        krb5-user=1.22.3-1 \
        ldap-utils=2.6.16+dfsg-1 \
        openssl \
        iproute2 \
        procps \
        acl \
        attr \
        ca-certificates \
        passwd=1:4.20.5-1 \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(dpkg-query -W -f='${Version}' passwd)" = "1:4.20.5-1"
# Rust syncrepl subscription client (compiled in the rust-builder
# stage above from the staged locked workspace; never apt-installed).
COPY --from=rust-builder /tmp/fetched-ldap-sync /usr/local/sbin/dxp4800-ldap-sync
COPY dxp4800-samba.sh /usr/local/sbin/dxp4800-samba
COPY 10-dxp4800-fence-health.script /usr/local/sbin/10-dxp4800-fence-health.script
RUN chmod 0755 /usr/local/sbin/dxp4800-ldap-sync /usr/local/sbin/dxp4800-samba /usr/local/sbin/10-dxp4800-fence-health.script \
    && mkdir -p /var/lib/samba /etc/samba/keytab \
    && chmod 0700 /var/lib/samba
# Samba's own privilege model: smbd must start as root to switch to each
# share user's uid (a non-root start exits 1 even with SETUID/SETGID).
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-samba.app.yaml /app-contract/app.yaml
COPY shares.conf.tmpl /app-contract/shares.conf.tmpl

# hadolint ignore=DL3002
USER 0
EXPOSE 139 445
# No in-container liveness probe: every observable is an authenticated
# SMB exchange. Liveness is the Quadlet unit (Restart=always) plus the
# build-time smoke (kinit + Kerberos SMB + NTLM refusal + discovery).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-samba"]
