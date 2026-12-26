# BorgBackup client (borg + ssh client on Debian trixie-slim).
#
# Canonical source: this file (public repo tools/tool-images/). Built in CI
# (tools/build-tool-images.sh, independent app-images workflow) and pushed
# to GHCR (ghcr.io/chalharu/dxp4800-borg:<app-version>); the site converger
# pulls the digest-pinned image — never built on the host
# (host builds need netavark/nftables the thin image must not carry).
# (apt pins refreshed with the monthly host update; see docs/build.md).
#
# Least privilege (alpha.12 remand — no waivers, no exemptions):
# borg only reads the backup sources and writes the remote repo over ssh,
# so the image runs as a non-root user with its own HOME for borg's
# cache/config dirs. Secrets (repokey, ssh key, known_hosts) arrive as
# group/other-readable mounts owned by this uid — the site procedure
# (docs/setup.md) chowns them to 1729 at provisioning; anything else
# fails LOUD at backup time instead of silently skipping. HEALTHCHECK
# NONE is explicit: this is a run-to-completion oneshot with no listener
# to probe; liveness is the timer/service state on the consuming site.
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends \
        borgbackup=1.4.0-5 \
        openssh-client=1:10.0p1-7+deb13u4 \
        ca-certificates=20250419+deb13u1 \
        libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 \
        libssl3t64=3.5.10-1~deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -u 1730 -d /home/borg -s /bin/sh borg \
    && mkdir -p /home/borg/.config/borg /home/borg/.cache/borg \
    && chown -R borg:borg /home/borg
ENV BORG_CONFIG_DIR=/home/borg/.config/borg \
    BORG_CACHE_DIR=/home/borg/.cache/borg
# numeric uid: resolvable by the host, same identity as borg
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-borg.app.yaml /app-contract/app.yaml

USER 1730
HEALTHCHECK NONE
ENTRYPOINT ["borg"]
