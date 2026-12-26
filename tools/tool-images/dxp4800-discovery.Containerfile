FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        avahi-daemon \
        avahi-utils \
        dbus \
        iproute2 \
        procps \
        curl \
        ca-certificates \
    && curl -fsSL -o /tmp/wsdd2.deb "https://deb.debian.org/debian/pool/main/w/wsdd2/wsdd2_1.8.7+dfsg-1.2_amd64.deb" \
    && echo "409bb6849587b4aac4fe3ad7873ebebb79472f4d0a90cca451d115adfd0dbaa6  /tmp/wsdd2.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/wsdd2.deb \
    && rm -f /tmp/wsdd2.deb \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-discovery.sh /usr/local/sbin/dxp4800-discovery
COPY dxp4800-discovery.app.yaml /app-contract/app.yaml
RUN chmod 0755 /usr/local/sbin/dxp4800-discovery
# Hadolint DL3002: discovery runs as root for host-network avahi/wsdd2
# sockets with the declared minimal capability set only (no share serving).
# hadolint ignore=DL3002
USER 0
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-discovery"]
