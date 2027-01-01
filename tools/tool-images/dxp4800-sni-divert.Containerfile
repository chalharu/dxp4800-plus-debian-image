# NAS-62 divert sidecar image (netns-shared with the SNI proxy pod).
#
# The sidecar installs the pod-netns TPROXY divert for transparent
# backends, reads it back once, then waits (no poll loop). Any install
# or read-back mismatch exits loud so the pod restarts. Host-side state
# (proxy VIP claim, host nft tables) is owned by converge ensure and
# boot replay, never by this container. See dxp4800-sni-divert.app.yaml
# (buildable twelfth image) and dxp4800-sni-divert.sh (--self-test smoke).
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# The install set is the measured minimum (iproute2 + nftables), pinned
# to exact trixie versions so the build is reproducible: the digest pin
# in the declaration and the render constant must match the published
# bytes exactly, which floating versions cannot guarantee. Same pinned
# discipline as the digest-pinned base above.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2=6.15.0-1 \
      nftables=1.1.3-1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 99 snidivert \
    && useradd -r -u 99 -g 99 -M -s /usr/sbin/nologin snidivert
COPY dxp4800-sni-divert.sh /usr/local/bin/dxp4800-sni-divert
# The sidecar manages pod-netns rules via NET_ADMIN (granted by the
# declaration, never wider); it never binds a client port and never
# touches host state. Liveness is the pod unit (Restart=always): an
# install/read-back failure exits loud, it never serves stale state.
USER 99
# No in-container liveness probe: the install plus the single read-back
# above is the health signal. Liveness is the pod Restart policy.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/dxp4800-sni-divert"]
