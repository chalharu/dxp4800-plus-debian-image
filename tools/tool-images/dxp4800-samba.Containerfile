# Standalone Samba member server + file shares, on Debian forky-slim.
#
# Authentication (review-1 item-9): the site's MIT KDC is a separate app.
# This image is NOT an AD DC: `security = user`, `server role =
# standalone server`, `kerberos method = dedicated keytab`. It validates
# cifs/<fqdn> service tickets from the mounted keytab; there is no LDAP,
# AD DNS zone, SYSVOL or GPO. NTLM is disabled by default.
#
# Version: Debian forky packages Samba 4.25.3 (trixie has 4.22.11). The
# Samba suite is pinned exactly. python3-samba is deliberately NOT
# installed (it is only a Recommends): the member server does not use
# samba-tool, so this image carries no Python interpreter.
#
# Test-only KDC: krb5-kdc/krb5-admin-server are installed so the
# build-time `--smoke` can provision a throwaway MIT realm and prove a
# real Kerberos SMB session against this image's smbd. The production
# entrypoint never starts a KDC; the production KDC is
# dxp4800-kdc.Containerfile. (This is why the packages are in the final
# layer rather than hidden in a build stage: the published image is the
# image that was smoke-tested.)
#
# Least privilege (measured, review-1 item-9):
#   - NET_BIND_SERVICE: 139/445 and mDNS 5353 are privileged ports.
#   - SETUID/SETGID: smbd switches to each share user's uid/gid. Without
#     them smbd aborts at startup (proved with capsh --drop).
#   - CHOWN: groupadd/useradd write /etc/gshadow (measured: without it
#     account reconciliation fails with "failure while writing changes").
#   - NET_ADMIN: wsdd2's multicast discovery (Windows browsing). SMB and
#     Kerberos themselves do not need it.
#   SYS_ADMIN/NET_RAW/DAC_OVERRIDE/FOWNER are NOT granted: dropping them
#   still passed Kerberos login + share read/write with fruit and
#   streams_xattr (capsh reproduction). The image runs as root because
#   smbd exits 1 when started as a non-root uid even with
#   SETUID/SETGID (measured); the DS-0002 waiver is path-scoped to this
#   file in .trivyignore.yaml.
FROM docker.io/library/debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        samba=2:4.25.3+dfsg-1 \
        samba-common-bin=2:4.25.3+dfsg-1 \
        smbclient=2:4.25.3+dfsg-1 \
        krb5-user=1.22.3-1 \
        krb5-kdc=1.22.3-1 \
        krb5-admin-server=1.22.3-1 \
        avahi-daemon \
        avahi-utils \
        dbus \
        iproute2 \
        procps \
        acl \
        attr \
        curl \
        ca-certificates \
    && curl -fsSL -o /tmp/wsdd2.deb "https://deb.debian.org/debian/pool/main/w/wsdd2/wsdd2_1.8.7+dfsg-1.2_amd64.deb" \
    && echo "409bb6849587b4aac4fe3ad7873ebebb79472f4d0a90cca451d115adfd0dbaa6  /tmp/wsdd2.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/wsdd2.deb \
    && rm -f /tmp/wsdd2.deb \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-samba.sh /usr/local/sbin/dxp4800-samba
RUN chmod 0755 /usr/local/sbin/dxp4800-samba \
    && mkdir -p /var/lib/samba /etc/samba/keytab \
    && chmod 0700 /var/lib/samba
# Samba's own privilege model: smbd must start as root to switch to each
# share user's uid (a non-root start exits 1 even with SETUID/SETGID).
# hadolint ignore=DL3002
USER 0
EXPOSE 139 445
# No in-container liveness probe: every observable is an authenticated
# SMB exchange. Liveness is the Quadlet unit (Restart=always) plus the
# build-time smoke (kinit + Kerberos SMB + NTLM refusal + discovery).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-samba"]
