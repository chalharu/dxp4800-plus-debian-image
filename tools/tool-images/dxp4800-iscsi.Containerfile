# iSCSI LIO target tooling (targetcli-fb + rtslib-fb on Debian trixie-slim).
#
# Canonical source: this file (public repo tools/tool-images/). Built in CI
# (tools/build-tool-images.sh, same workflow that builds the host image)
# and published as a release asset (dxp4800-tool-iscsi_<ver>.tar.gz); the
# private site repo loads it during deploy.sh — never built on the host
# (host builds need netavark/nftables the thin image must not carry).
# (rebuilt when this file changes; apt versions pinned per hadolint DL3008
# and refreshed with the monthly host update — security updates are wanted,
# so never let these pins age more than one cycle; see docs/build.md).
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        targetcli-fb=1:2.1.53-1.3 \
        python3-rtslib-fb=2.1.76-3 \
    && rm -rf /var/lib/apt/lists/*
