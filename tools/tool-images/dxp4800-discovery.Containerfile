# Host-network discovery-only app (alpha.16): advertises entry IPs from
# generated avahi service files and wsdd2 config. Never serves SMB/LDAP.
#
# Multi-stage shadow removal: the builder installs the suite (avahi's
# postinst mints the avahi/messagebus users through adduser) and the
# runtime reinstalls the same suite, takes over the four account files,
# then removes the shadow set entirely. Measured entry points for shadow
# here: NO build-time groupadd/useradd in this image (no such calls) and
# no runtime account-tool calls either (the entrypoint only starts
# daemons and records applied config) — the sole shadow pull is the
# avahi-daemon -> adduser -> passwd dependency chain plus the forky-slim
# base set. The daemons drop privileges via setuid(2) and resolve names
# through the retained /etc/passwd + /etc/group conffiles, so nothing
# at runtime needs the shadow binaries.
#
# Removal uses dpkg --remove --force-depends (not apt): apt would drag
# avahi-daemon out through the adduser chain, while dpkg keeps every
# daemon installed and only drops the account tools (their conffiles
# stay). If a future package set adds a direct passwd/login dependency
# beyond this chain, the proof below fails loud and the pin is
# revisited, never silently widened.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS builder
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
    && echo "409bb6849587b4aac4fe3ad7873e6bebb79472f4d0a90cca451d115adfd0dbaa6  /tmp/wsdd2.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/wsdd2.deb \
    && rm -f /tmp/wsdd2.deb \
    && rm -rf /var/lib/apt/lists/*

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
    && echo "409bb6849587b4aac4fe3ad7873e6bebb79472f4d0a90cca451d115adfd0dbaa6  /tmp/wsdd2.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/wsdd2.deb \
    && rm -f /tmp/wsdd2.deb \
    && rm -rf /var/lib/apt/lists/*
# Account files minted by the builder (avahi/messagebus users resolve
# from these; the shadow binaries removed below never own them).
COPY --from=builder /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/
COPY dxp4800-discovery.sh /usr/local/sbin/dxp4800-discovery
COPY dxp4800-discovery.app.yaml /app-contract/app.yaml
# su is deliberately absent from the proof loop below: it survives
# the login removal (another installed package provides its own su),
# so its presence says nothing about shadow. The dpkg-query checks
# prove the login/passwd packages are gone, and the five remaining
# tools exist only in the passwd package.
RUN chmod 0755 /usr/local/sbin/dxp4800-discovery \
    && dpkg --remove --force-depends adduser passwd login \
    && for tool in useradd groupadd usermod userdel chpasswd; do \
        if command -v "${tool}" >/dev/null 2>&1; then \
            echo "shadow still present: ${tool}" >&2; exit 1; \
        fi; \
    done \
    && getent passwd avahi >/dev/null \
    && getent passwd messagebus >/dev/null \
    && ! dpkg-query -W -f='${Status}' passwd 2>/dev/null | grep -q 'install ok installed' \
    && ! dpkg-query -W -f='${Status}' login 2>/dev/null | grep -q 'install ok installed' \
    && ! dpkg-query -W -f='${Status}' adduser 2>/dev/null | grep -q 'install ok installed'
# Hadolint DL3002: discovery runs as root for host-network avahi/wsdd2
# sockets with the declared minimal capability set only (no share serving).
# hadolint ignore=DL3002
USER 0
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-discovery"]
