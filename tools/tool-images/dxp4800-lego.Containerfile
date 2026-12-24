# Lego ACME client (Let's Encrypt, Cloudflare DNS-01, ARI).
#
# Version: lego v5.10.3 (EC384/P-384 default since v5.9, ARI enabled by
# default). The binary is fetched from the upstream GitHub release at
# build time (pinned version in dxp4800-lego.app.yaml); the smoke
# asserts `lego --version` carries that pin.
FROM docker.io/library/debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        openssl \
        procps \
    && rm -rf /var/lib/apt/lists/* \
    && LEGO_VERSION="v5.10.3" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/lego.tar.gz \
        "https://github.com/go-acme/lego/releases/download/${LEGO_VERSION}/lego_${LEGO_VERSION}_linux_amd64.tar.gz" \
    && tar -xzf /tmp/lego.tar.gz -C /tmp lego \
    && install -m 0755 /tmp/lego /usr/local/bin/lego \
    && rm -f /tmp/lego.tar.gz /tmp/lego \
    && lego --version
COPY dxp4800-lego.sh /usr/local/sbin/dxp4800-lego
RUN chmod 0755 /usr/local/sbin/dxp4800-lego \
    && groupadd -r -g 1734 dxp4800-ldap \
    && groupadd -r -g 1736 dxp4800-lego \
    && useradd -r -u 1736 -g 1736 -G 1734 -M -s /usr/sbin/nologin dxp4800-lego \
    && mkdir -p /var/lib/lego /lego-out \
    && chmod 0700 /var/lib/lego \
    && chmod 0750 /lego-out \
    && chown 1736:1736 /var/lib/lego \
    && chown 1736:1734 /lego-out
# Least privilege: the issuer runs as uid 1736 (non-root, supplementary
# group 1734 so the LDAP reader traverses the output dir). No
# capabilities: DNS-01 binds nothing (outbound HTTPS only).
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-lego.app.yaml /app-contract/app.yaml

USER 1736
# No ports: DNS-01 needs no inbound listener.
# No in-container liveness probe: issuance state is file-based.
# Liveness is the Quadlet unit (Restart=always) plus the build-time
# --smoke proof (version + SAN render + P-384 + ARI + token shape).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-lego"]
