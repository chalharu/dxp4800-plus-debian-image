# SMART collector (smartmontools on Debian trixie-slim).
#
# Canonical source: this file (public repo tools/tool-images/). Built in CI
# (tools/build-tool-images.sh, independent app-images workflow) and pushed
# to GHCR (ghcr.io/chalharu/dxp4800-smart:<app-version>); the site converger
# pulls the digest-pinned image — never built on the host
# (host builds need netavark/nftables the thin image must not carry).
# Runs with per-disk --device passthrough (see site-services/smart/smart-collect).
# (apt pins refreshed with the monthly host update; see docs/build.md).
#
# Least privilege (alpha.12 remand — no waivers, no exemptions):
# smartctl only READS (scan, health, attributes, serials), so the image
# runs as a non-root user in the disk group (raw block nodes are
# root:disk on the host, same gid here) and the runtime grants only the
# ioctls it needs (SYS_RAWIO for SG_IO, SYS_ADMIN for NVMe admin
# commands) instead of --privileged. HEALTHCHECK NONE is explicit:
# this is a run-to-completion oneshot with no listener to probe;
# liveness is the timer/service state on the consuming site.
# Security pins (fail-closed CI vuln gate): plain `apt-get install`
# never upgrades what the base image already ships, so fixable
# HIGH/CRITICAL CVEs in pre-installed libs are pinned explicitly here
# (apt pins ride the monthly refresh; see docs/build.md).
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install -y --no-install-recommends \
        smartmontools=7.4-3 \
        libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 \
        libssl3t64=3.5.10-1~deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 1729 -g disk -d /nonexistent -s /usr/sbin/nologin smartmon
# numeric uid: resolvable by the host, same identity as smartmon
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-smart.app.yaml /app-contract/app.yaml

USER 1729
HEALTHCHECK NONE
ENTRYPOINT ["smartctl"]
