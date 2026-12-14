# Samba 4 AD DC (the site's Local KDC) + file server, on Debian forky-slim.
#
# Replaces the alpha.13/alpha.15 ServerContainers mirror: that image is a
# standalone server (`server role = standalone`), so SMB authentication is
# NTLMv2 and there is no KDC at all. This image provisions an Active
# Directory domain and serves its shares from the same DC, so domain
# clients authenticate with Kerberos (NTLM is disabled by default) and
# Time Machine/macOS flows ride the RFC 2307 uid/gid mapping.
#
# Version: Debian forky packages Samba 4.25.3 (the newest stable series;
# trixie still has 4.22.11). The Samba suite (samba*, smbclient) is
# pinned exactly so a forky point-release cannot float the DC's version
# in; the surrounding tools (avahi/dbus/iproute2/krb5) intentionally
# float with the pinned base digest -- they are unrelated to the DC and
# forky moves too often for exact pins to be maintainable.
#
# Least privilege: the DC needs the AD ports (53/88/135/139/389/445/464/
# 636/3268/3269), so it runs with host networking, root inside the
# container (Samba's own privilege model) and only NET_BIND_SERVICE +
# NET_ADMIN (WSD/LLMNR multicast for wsdd2) + SYS_ADMIN (Samba stores
# sysvol NT ACLs in security.NTACL xattrs, which the kernel gates on
# CAP_SYS_ADMIN; documented in the app declaration). No --privileged, no host devices, no host mounts beyond
# the declared volumes.
#
# wsdd2 is not in forky anymore (forky ships the Python `wsdd` instead);
# the Debian trixie package is a leaf C binary (Depends: ksmbd-tools |
# samba, libc6), so it is fetched by hash and installed explicitly. The
# SHA256 is pinned here; a new trixie package requires a reviewed bump.
FROM docker.io/library/debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        samba=2:4.25.3+dfsg-1 \
        samba-ad-dc=2:4.25.3+dfsg-1 \
        samba-ad-provision=2:4.25.3+dfsg-1 \
        samba-common-bin=2:4.25.3+dfsg-1 \
        python3-samba=2:4.25.3+dfsg-1 \
        smbclient=2:4.25.3+dfsg-1 \
        krb5-user \
        avahi-daemon \
        avahi-utils \
        dbus \
        iproute2 \
        procps \
        ca-certificates \
    && python3 -c 'import urllib.request; urllib.request.urlretrieve("https://deb.debian.org/debian/pool/main/w/wsdd2/wsdd2_1.8.7+dfsg-1.2_amd64.deb", "/tmp/wsdd2.deb")' \
    && echo "409bb6849587b4aac4fe3ad7873ebebb79472f4d0a90cca451d115adfd0dbaa6  /tmp/wsdd2.deb" | sha256sum -c - \
    && apt-get install -y --no-install-recommends /tmp/wsdd2.deb \
    && rm -f /tmp/wsdd2.deb \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-samba-dc.sh /usr/local/sbin/dxp4800-samba-dc
RUN chmod 0755 /usr/local/sbin/dxp4800-samba-dc \
    && mkdir -p /var/lib/samba /etc/samba \
    && chmod 0700 /var/lib/samba
# Samba's own privilege model: the DC runs as root inside the container
# (the Debian samba-ad-dc unit has no User= either: the DC owns the KDC
# keys, binds the AD ports and sets sysvol NT ACLs). This is an inherent
# property of the workload: the DS-0002 waiver lives in the repository
# .trivyignore.yaml (path-scoped to this file; passed to the static gate
# with --ignorefile), and the plain .trivyignore carries it to the shared
# linter service, which cannot pass the YAML form. hadolint's own DL3002
# exception is inline below.
# hadolint ignore=DL3002
USER 0
EXPOSE 53 88 135 139 389 445 464 636 3268 3269
# No in-container probe: every observable is authenticated (LDAP/Kerberos/
# SMB), so a fake liveness check would assert nothing. Liveness is the
# Quadlet unit (Restart=always) plus the build-time `--smoke` proof, which
# provisions a throwaway domain and proves kinit + Kerberos SMB + NTLM
# refusal. The site's monthly SMB checks cover the running host.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-samba-dc"]
