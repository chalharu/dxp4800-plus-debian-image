# Heimdal KDC for the site (hdb-ldap backend; no kadmind/kpasswdd).
#
# Authentication model: principals live in OpenLDAP (single entry per
# person: posix + krb5KDCEntry AUX). Passwords flow exclusively through
# LDAP (ldappasswd -> smbk5pwd -> krb5Key); kadmin only provisions the
# realm, re-keys the cifs/host service principals and extracts the
# keytab the standalone Samba member consumes. kadmind (749) and
# kpasswdd (464) are never started — administration is kadmin local-only
# and passwords change via LDAP (the smoke proves both ports closed).
#
# Version: Debian forky ships Heimdal 7.8 (RFC 8009 aes-sha2 enctypes
# supported). kdc/kadmind/kpasswdd come from heimdal-kdc; kadmin/kinit/
# ktutil/klist from heimdal-clients; ldap-utils gives the ldappasswd/
# ldapadd read-backs. The suite is pinned exactly.
#
# Multi-stage shadow removal: the builder installs the suite and mints
# the 1734/1735 identities; the runtime reinstalls the same suite, takes
# over the four account files, then removes passwd(8)/login entirely.
# Measured entry points for shadow here: build-time groupadd/useradd
# only (Containerfile) — the entrypoint never calls useradd/groupadd/
# usermod/userdel, and no installed package depends on passwd or login
# (slapd/heimdal/ldap-utils/openssl/procps/ca-certificates carry no such
# dependency in forky). The daemons drop privileges via setuid(2) and
# resolve names through the retained /etc/passwd + /etc/group conffiles,
# so nothing at runtime needs the shadow binaries.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        heimdal-kdc=7.8.git20240113.1b4565a+dfsg-2 \
        heimdal-clients=7.8.git20240113.1b4565a+dfsg-2 \
        ldap-utils=2.6.16+dfsg-1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 1734 dxp4800-ldap \
    && groupadd -r -g 1735 dxp4800-heimdal \
    && useradd -r -u 1735 -g 1735 -G 1734 -M -s /usr/sbin/nologin dxp4800-heimdal

FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        heimdal-kdc=7.8.git20240113.1b4565a+dfsg-2 \
        heimdal-clients=7.8.git20240113.1b4565a+dfsg-2 \
        ldap-utils=2.6.16+dfsg-1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Account files minted by the builder (the entrypoint and the daemons
# resolve uid 1735 + groups 1735/1734 from these; the shadow binaries
# removed below never own them).
COPY --from=builder /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/
COPY dxp4800-heimdal.sh /usr/local/sbin/dxp4800-heimdal
RUN chmod 0755 /usr/local/sbin/dxp4800-heimdal \
    && mkdir -p /var/lib/heimdal /keytab /etc/ldap-ca \
    && chmod 0750 /var/lib/heimdal \
    && chown 1735:1734 /var/lib/heimdal \
    && touch /etc/krb5.conf \
    && chown 1735:1735 /etc/krb5.conf
# Shadow removal: useradd/groupadd/usermod/userdel/su leave the image.
# `dpkg --remove` (not purge) keeps the /etc/{passwd,group,shadow,
# gshadow} conffiles the daemons resolve through; no installed package
# in this image depends on passwd or login, so nothing else is dragged
# out (if a future package set adds such a dependency this step fails
# loud and the pin is revisited, never silently widened). The proof
# below it fails the build if any shadow binary or package survives.
# su is deliberately absent from the loop below: it survives the
# login removal (another installed package provides its own su), so
# its presence says nothing about shadow. The dpkg-query checks after
# the loop prove the login/passwd packages are gone, and the five
# remaining tools exist only in the passwd package.
RUN dpkg --remove passwd login \
    && for tool in useradd groupadd usermod userdel chpasswd; do \
        if command -v "${tool}" >/dev/null 2>&1; then \
            echo "shadow still present: ${tool}" >&2; exit 1; \
        fi; \
    done \
    && getent passwd dxp4800-heimdal >/dev/null \
    && getent group dxp4800-heimdal >/dev/null \
    && getent group dxp4800-ldap >/dev/null \
    && ! dpkg-query -W -f='${Status}' passwd 2>/dev/null | grep -q 'install ok installed' \
    && ! dpkg-query -W -f='${Status}' login 2>/dev/null | grep -q 'install ok installed'
# Least privilege: the KDC runs as the dedicated uid 1735 (non-root).
# The realm state (m-key, profiles, logs) is owned by that uid; the
# m-key is group-shared 0640 with the LDAP uid (supplementary group
# above) on a 0750 dataset. Port 88 is bound via NET_BIND_SERVICE, not
# via root. The container runs DropCapability=ALL + NET_BIND_SERVICE
# only (Quadlet). No DS-0002 waiver: the image no longer runs as root.
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-heimdal.app.yaml /app-contract/app.yaml

USER 1735
EXPOSE 88
# No in-container liveness probe: every observable is an authenticated
# Kerberos exchange. Liveness is the Quadlet unit (Restart=always) plus
# the build-time --smoke proof (realm + sync + kinit read-back).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-heimdal"]
