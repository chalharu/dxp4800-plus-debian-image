# NAS-62 divert sidecar image (netns-shared with the HAProxy proxy).
#
# The proxy itself is the official HAProxy image (pinned in
# dxp4800-sni-proxy.app.yaml `containers`); this image carries only the
# divert sidecar: iproute2 + nftables + arping plus
# dxp4800-sni-divert.sh, which holds the proxy VIP (gratuitous ARP), the
# mark divert for transparent backends, and the live rule read-back. Any
# read-back mismatch exits loud and the pod restarts.
FROM debian:forky-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 nftables iputils-arping \
    && rm -rf /var/lib/apt/lists/*
COPY dxp4800-sni-divert.sh /usr/local/bin/dxp4800-sni-divert
ENTRYPOINT ["/usr/local/bin/dxp4800-sni-divert"]
