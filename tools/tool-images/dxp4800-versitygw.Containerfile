# Versity S3 Gateway (posix backend) for the site's S3 endpoint.
#
# Version: upstream VersityGW v1.12.0 (GitHub release tarball, sha256
# pinned below and verified at build time). The gateway translates S3
# to a posix filesystem whose top-level subdirectories are buckets —
# exactly the layout of the existing tank mirror target it serves.
# TLS terminates here (lego bundle via /tls-le/versitygw, combined
# leaf+chain assembled loud-fail by the entrypoint). No plaintext
# listener, no WebUI, no extra admin port: the only socket is :443.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        openssl \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && VGW_VERSION="v1.12.0" \
    && VGW_SHA256="15b44981a0e50e3c96eaa44c416b396a12122fe3f625e71f2db1c26cf36d508e" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/versitygw.tar.gz \
        "https://github.com/versity/versitygw/releases/download/${VGW_VERSION}/versitygw_${VGW_VERSION}_Linux_x86_64.tar.gz" \
    && printf '%s  /tmp/versitygw.tar.gz\n' "${VGW_SHA256}" | sha256sum -c - \
    && tar -xzf /tmp/versitygw.tar.gz -C /tmp "versitygw_${VGW_VERSION}_Linux_x86_64/versitygw" \
    && install -m 0755 "/tmp/versitygw_${VGW_VERSION}_Linux_x86_64/versitygw" /usr/local/bin/versitygw \
    && rm -rf /tmp/versitygw.tar.gz "/tmp/versitygw_${VGW_VERSION}_Linux_x86_64" \
    && versitygw --version
COPY dxp4800-versitygw.sh /usr/local/sbin/dxp4800-versitygw
COPY dxp4800-versitygw-smoke.py /usr/local/lib/dxp4800-versitygw-smoke.py
RUN chmod 0755 /usr/local/sbin/dxp4800-versitygw /usr/local/lib/dxp4800-versitygw-smoke.py \
    && groupadd -r -g 1734 dxp4800-tls \
    && groupadd -r -g 1732 dxp4800-versitygw \
    && useradd -r -u 1732 -g 1732 -G 1734 -M -s /usr/sbin/nologin dxp4800-versitygw \
    && mkdir -p /data /var/lib/versitygw /tls-le \
    && chown 1732:1732 /data /var/lib/versitygw \
    && chmod 0700 /data /var/lib/versitygw
# Least privilege: the gateway runs as uid 1732 (non-root). Port 443 is
# bound via NET_BIND_SERVICE, not via root (same isolation proof shape as
# the LDAP image: non-root without the cap is denied). Supplementary
# group 1734 lets the gateway read the lego-published 0640 group-1734
# bundle without ever seeing the Cloudflare token (mounted only in lego).
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-versitygw.app.yaml /app-contract/app.yaml

USER 1732
EXPOSE 443
# TLS-only port: :443 is the only listener (no 7070 anywhere); plain
# HTTP on it gets a 400 TLS-only refusal, never S3.
# No in-container liveness probe: the entry probe is a TLS-verified S3
# read-back through the committed DNAT. Liveness is the Quadlet unit
# (Restart=always) plus the build-time --smoke proof (TLS + S3
# PUT/GET/LIST/DELETE round-trip + negatives).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-versitygw"]
