# MIT Kerberos KDC for the site (independent app; no Samba, no LDAP).
#
# The site's Samba server is a standalone member that trusts this KDC via
# a dedicated keytab. This image owns only the realm database and the
# exported service keytab. It is NOT an AD DC: there is no LDAP server,
# AD DNS zone, SYSVOL or GPO.
#
# Base: Debian forky (the same base as the Samba member image, so the
# pinned krb5 suite is consistent across the two apps). krb5 1.22.3 is
# the forky suite; the package set is pinned exactly.
FROM docker.io/library/debian:forky-slim@sha256:d337dc50fa1d5493005d8356c64244e64ec221f72204033e93a62845f2358b05
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        krb5-kdc=1.22.3-1 \
        krb5-admin-server=1.22.3-1 \
        krb5-user=1.22.3-1 \
        openssl \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-kdc.sh /usr/local/sbin/dxp4800-kdc
RUN chmod 0755 /usr/local/sbin/dxp4800-kdc \
    && mkdir -p /var/lib/krb5kdc /etc/krb5kdc /keytab \
    && chmod 0700 /var/lib/krb5kdc
# The Debian krb5-kdc unit runs the KDC as root (no User=): the realm
# database and stash are written by kdb5_util/kadmin.local, and only the
# KDC port needs a privilege. Root is therefore inherent to this
# workload; the DS-0002 config waiver is path-scoped to this file in
# .trivyignore.yaml. No capability beyond NET_BIND_SERVICE is declared.
# Measured (review3 item-5, Ubuntu krb5-kdc host trial):
#   root-owned 0700 state + `kdb5_util create` as nobody -> "Permission
#   denied while creating database" (rc=1); as root -> success.
# Measured (review4 item-5, capsh isolation): root binds :88 OK, but
#   `capsh --drop=cap_net_bind_service` -> bind :88 `Permission denied`.
# Hence root (DAC for the DB/stash) + NET_BIND_SERVICE (for :88) and
# nothing else. The container runs as root with DropCapability=ALL +
# NET_BIND_SERVICE only (Quadlet), matching both measurements.
# hadolint ignore=DL3002
USER 0
EXPOSE 88
# No in-container liveness probe: every observable is an authenticated
# Kerberos exchange. Liveness is the Quadlet unit (Restart=always) plus
# the build-time --smoke proof (kinit + TGT + keytab read-back).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-kdc"]
