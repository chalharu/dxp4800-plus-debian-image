# iSCSI LIO target tooling (targetcli-fb + rtslib-fb on Debian trixie-slim).
#
# Canonical source: this file (public repo tools/tool-images/). Built in CI
# (tools/build-tool-images.sh, independent app-images workflow) and pushed
# to GHCR (ghcr.io/chalharu/dxp4800-iscsi:<app-version>); the site converger
# pulls the digest-pinned image — never built on the host
# (host builds need netavark/nftables the thin image must not carry).
# (rebuilt when this file changes; apt versions pinned per hadolint DL3008
# and refreshed with the monthly host update — security updates are wanted,
# so never let these pins age more than one cycle; see docs/build.md).
#
# Least privilege (alpha.12 remand — no waivers, no exemptions):
# the setup runs as a non-root uid with only the capabilities LIO needs
# (DAC_OVERRIDE + SYS_ADMIN for configfs, granted at runtime — the kernel
# LIO API is root-gated, so a bare non-root user could never configure
# it). Dropping --privileged still confines namespaces, devices, mounts
# and re-enables seccomp/labeling. HEALTHCHECK is genuine: this image
# stays UP holding the Quadlet unit (sleep infinity after setup), so the
# probe exercises the LIO management plane on every interval.
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        targetcli-fb=1:2.1.53-1.3 \
        python3-rtslib-fb=2.1.76-3 \
        libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 \
        libssl3t64=3.5.10-1~deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1 \
        openssl-provider-legacy=3.5.10-1~deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -u 1731 -d /home/iscsi -s /usr/sbin/nologin iscsi
# numeric uid: resolvable by the host, same identity as iscsi
# (home dir owned by the user: targetcli reads its prefs/history there)
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-iscsi.app.yaml /app-contract/app.yaml

USER 1731
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 CMD ["targetcli", "/iscsi", "ls"]
