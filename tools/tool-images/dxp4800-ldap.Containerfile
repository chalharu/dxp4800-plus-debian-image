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
# Version: Debian forky ships OpenLDAP 2.6.14. The suite is pinned
# exactly. slapd-contrib carries the smbk5pwd overlay; ldap-utils gives
# the smoke its ldapsearch/ldappasswd/ldapmodify/slapcat read-backs.
# The Heimdal KDC reads this directory via hdb-ldap (separate app).
FROM docker.io/library/debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        slapd=2.6.14+dfsg-2+b1 \
        slapd-contrib=2.6.14+dfsg-2+b1 \
        ldap-utils=2.6.14+dfsg-2+b1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY ldap-schema/hdb.schema /usr/local/share/dxp4800-ldap/hdb.schema
COPY ldap-schema/samba.schema /usr/local/share/dxp4800-ldap/samba.schema
COPY dxp4800-ldap.sh /usr/local/sbin/dxp4800-ldap
RUN chmod 0755 /usr/local/sbin/dxp4800-ldap \
    && groupadd -r -g 1734 dxp4800-ldap \
    && useradd -r -u 1734 -g 1734 -M -s /usr/sbin/nologin dxp4800-ldap \
    && mkdir -p /var/lib/ldap /ldap-ca \
    && chmod 0700 /var/lib/ldap \
    && chown -R 1734:1734 /var/lib/ldap /ldap-ca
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
