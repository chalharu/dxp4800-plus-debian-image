# BorgBackup client (borg + ssh client on Debian trixie-slim).
#
# Canonical source: this file (public repo tools/tool-images/). Built in CI
# (tools/build-tool-images.sh, same workflow that builds the host image)
# and published as a release asset (dxp4800-tool-borg_<ver>.tar.gz); the
# private site repo loads it during deploy.sh — never built on the host
# (host builds need netavark/nftables the thin image must not carry).
# (apt pins refreshed with the monthly host update; see docs/build.md).
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        borgbackup=1.4.0-5 \
        openssh-client=1:10.0p1-7+deb13u4 \
        ca-certificates=20250419+deb13u1 \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["borg"]
