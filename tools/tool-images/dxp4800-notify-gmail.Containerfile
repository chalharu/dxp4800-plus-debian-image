# Contract-pinned gmail notification channel plugin.
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive DXP4800_CHANNEL=gmail
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates=20250419+deb13u1 curl=8.14.1-2+deb13u7 \
        libc-bin=2.41-12+deb13u6 libc6=2.41-12+deb13u6 \
        libssl3t64=3.5.10-1~deb13u1 libzstd1=1.5.7+dfsg-1+deb13u1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 1740 -M -d /nonexistent -s /usr/sbin/nologin dxp4800-notify
COPY dxp4800-notify-channel.sh /usr/local/bin/notify-channel
COPY dxp4800-notify-gmail.app.yaml /app-contract/app.yaml
RUN chmod 0755 /usr/local/bin/notify-channel
USER 1740
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/notify-channel"]
