# NAS-62 divert sidecar image (netns-shared with the SNI proxy pod).
#
# The sidecar holds the proxy VIP (gratuitous ARP), the mark divert for
# transparent backends, and the live rule read-back; any mismatch exits
# loud so the pod restarts. See dxp4800-sni-divert.app.yaml (buildable
# twelfth image) and dxp4800-sni-divert.sh (--self-test smoke).
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# The install set is the measured minimum (iproute2 + nftables +
# iputils-arping); versions float with the trixie base pin above, same
# discipline as the other script-carrying tool images.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 nftables iputils-arping \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 99 snidivert \
    && useradd -r -u 99 -g 99 -M -s /usr/sbin/nologin snidivert
COPY dxp4800-sni-divert.sh /usr/local/bin/dxp4800-sni-divert
# The sidecar manages pod-netns addresses/rules via NET_ADMIN/NET_RAW
# (granted by the declaration, never wider); it never binds a client
# port. Liveness is the pod unit (Restart=always) plus the read-back
# loop below: a hold failure exits loud, it never serves stale state.
USER 99
# No in-container liveness probe: every observable is a host-netns rule
# read-back the loop itself asserts. Liveness is the pod Restart policy.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/dxp4800-sni-divert"]
