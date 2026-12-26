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
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        heimdal-kdc=7.8.git20240113.1b4565a+dfsg-2 \
        heimdal-clients=7.8.git20240113.1b4565a+dfsg-2 \
        ldap-utils=2.6.14+dfsg-2+b1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-heimdal.sh /usr/local/sbin/dxp4800-heimdal
RUN chmod 0755 /usr/local/sbin/dxp4800-heimdal \
    && groupadd -r -g 1734 dxp4800-ldap \
    && groupadd -r -g 1735 dxp4800-heimdal \
    && useradd -r -u 1735 -g 1735 -G 1734 -M -s /usr/sbin/nologin dxp4800-heimdal \
    && mkdir -p /var/lib/heimdal /keytab /etc/ldap-ca \
    && chmod 0750 /var/lib/heimdal \
    && chown 1735:1734 /var/lib/heimdal \
    && touch /etc/krb5.conf \
    && chown 1735:1735 /etc/krb5.conf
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
