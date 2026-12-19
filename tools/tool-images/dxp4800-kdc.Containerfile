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
FROM docker.io/library/debian:forky-slim@sha256:6bd3e4bd2fb4da3eb182c2771284c8435312ca9c723ac0890c722337115ed7b3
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
    && groupadd -r -g 1733 dxp4800-kdc \
    && useradd -r -u 1733 -g 1733 -M -s /usr/sbin/nologin dxp4800-kdc \
    && mkdir -p /var/lib/krb5kdc /etc/krb5kdc /keytab \
    && chmod 0700 /var/lib/krb5kdc \
    && touch /etc/krb5.conf \
    && chown -R 1733:1733 /var/lib/krb5kdc /etc/krb5kdc /keytab /etc/krb5.conf
# Least privilege (measured, Review5 item-4): the KDC runs as the
# dedicated uid 1733 (non-root). The realm DB/stash and the exported
# keytab are owned by that uid, so kdb5_util/kadmin.local/krb5kdc need no
# uid 0. Port 88 is bound via NET_BIND_SERVICE, not via root. Capsh
# isolation (CI static gate): non-root binding :88 without the cap gets
# `Permission denied`; with `--cap-add NET_BIND_SERVICE` the same uid
# binds; root with `--drop=cap_net_bind_service` is likewise denied.
# Hence dedicated uid + NET_BIND_SERVICE and nothing else. The container
# runs DropCapability=ALL + NET_BIND_SERVICE only (Quadlet), matching
# the measurements. No DS-0002 waiver: the image no longer runs as root.
USER 1733
EXPOSE 88
# No in-container liveness probe: every observable is an authenticated
# Kerberos exchange. Liveness is the Quadlet unit (Restart=always) plus
# the build-time --smoke proof (kinit + TGT + keytab read-back).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-kdc"]
