# OpenLDAP directory for the site (identity台帳 + password source of truth).
#
# Authentication model: natural persons live here (userPassword is the
# password正本); smbk5pwd syncs each password modify to the Heimdal
# Kerberos keys (krb5Key), the NT hash (sambaNTPassword) and shadow data
# on the SAME entry. The krb5KDCEntry AUX rides on the posix STRUCTURAL
# class (single entry per person — no split principal entries). The krb5
# sync needs the Heimdal hdb.schema (vendored) and the KDC master key
# (read-only mount of the Heimdal state dir). Without a readable key the
# directory still starts and binds; a generated constraint overlay makes
# password changes fail closed (constraint violation, no partial sync)
# until the key is readable and LDAP restarts (never silent unsealed
# sync).
#
# Version: Debian forky ships OpenLDAP 2.6.16. The suite is pinned
# exactly. slapd-contrib carries the smbk5pwd overlay; ldap-utils gives
# the smoke its ldapsearch/ldappasswd/ldapmodify/slapcat read-backs.
# The Heimdal KDC reads this directory via hdb-ldap (separate app).
#
# Multi-stage shadow removal: the builder installs the suite and mints
# the 1734 identity; the runtime reinstalls the same suite, takes over
# the four account files, then removes passwd(8)/login entirely.
# Measured entry points for shadow here: build-time groupadd/useradd
# only (Containerfile) — the entrypoint never calls useradd/groupadd/
# usermod/userdel, and no installed package depends on passwd or login
# (slapd/slapd-contrib/ldap-utils/openssl/procps/ca-certificates carry
# no such dependency in forky). slapd drops to the entrypoint uid
# through its own setuid path and resolves names through the retained
# /etc/passwd + /etc/group conffiles, so nothing at runtime needs the
# shadow binaries.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        slapd=2.6.16+dfsg-1 \
        slapd-contrib=2.6.16+dfsg-1 \
        ldap-utils=2.6.16+dfsg-1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 1734 dxp4800-ldap \
    && useradd -r -u 1734 -g 1734 -M -s /usr/sbin/nologin dxp4800-ldap

FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        slapd=2.6.16+dfsg-1 \
        slapd-contrib=2.6.16+dfsg-1 \
        ldap-utils=2.6.16+dfsg-1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Account files minted by the builder (the entrypoint and slapd resolve
# uid 1734 from these; the shadow binaries removed below never own them).
COPY --from=builder /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/
COPY ldap-schema/hdb.schema /usr/local/share/dxp4800-ldap/hdb.schema
COPY ldap-schema/samba.schema /usr/local/share/dxp4800-ldap/samba.schema
COPY dxp4800-ldap.sh /usr/local/sbin/dxp4800-ldap
RUN chmod 0755 /usr/local/sbin/dxp4800-ldap \
    && mkdir -p /var/lib/ldap /ldap-ca \
    && chmod 0700 /var/lib/ldap \
    && chown -R 1734:1734 /var/lib/ldap /ldap-ca
# Shadow removal: useradd/groupadd/usermod/userdel/su leave the image.
# `dpkg --remove` (not purge) keeps the /etc/{passwd,group,shadow,
# gshadow} conffiles slapd resolves through; no installed package in
# this image depends on passwd or login, so nothing else is dragged out
# (if a future package set adds such a dependency this step fails loud
# and the pin is revisited, never silently widened). The proof below it
# fails the build if any shadow binary or package survives.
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
    && getent passwd dxp4800-ldap >/dev/null \
    && getent group dxp4800-ldap >/dev/null \
    && ! dpkg-query -W -f='${Status}' passwd 2>/dev/null | grep -q 'install ok installed' \
    && ! dpkg-query -W -f='${Status}' login 2>/dev/null | grep -q 'install ok installed'
# Least privilege (measured, KDC pattern): the directory runs as the
# dedicated uid 1734 (non-root). The DB, generated config, TLS material
# and backups are owned by that uid, so slapd/slapcat/slaptest need no
# uid 0. Loopback 389/636 are bound via NET_BIND_SERVICE, not via root.
# The container runs DropCapability=ALL + NET_BIND_SERVICE only
# (Quadlet), matching the measurements. No DS-0002 waiver: the image no
# longer runs as root.
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-ldap.app.yaml /app-contract/app.yaml

USER 1734
EXPOSE 389 636
# No in-container liveness probe: every observable needs an authenticated
# bind. Liveness is the Quadlet unit (Restart=always) plus the build-time
# --smoke proof (seed + sync read-back + negatives + slapcat round-trip).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-ldap"]
