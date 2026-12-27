# Lego ACME client (Let's Encrypt, Cloudflare DNS-01, ARI).
#
# Version: lego v5.10.3 (EC384/P-384 default since v5.9, ARI enabled by
# default). The binary is fetched from the upstream GitHub release at
# build time (pinned version in dxp4800-lego.app.yaml); the smoke
# asserts `lego --version` carries that pin.
#
# Distroless runtime: the final stage is gcr.io/distroless/static with
# only the upstream lego binary, the static wrapper binary (a Rust port
# of the old shell entrypoint, pure std, no shell/openssl/curl/procps)
# and the CA bundle. TLS/X.509 read-backs the shell did via openssl(1)
# (SAN, expiry, P-384) live in the wrapper's pure-DER parser
# (wrappers/cert.rs). See base-distroless.pin for the CA-freshness
# contract (the bundle refreshes with the pin, tracked by Renovate).
# Builder stages fetch + verify exactly as before (version pin for lego
# has no upstream sha256 to check against; the --smoke version
# read-back is the verification) — verification is not weakened.

# Stage 1 (fetcher): upstream lego binary + account/dataset identity.
# The distroless final stage has no useradd(8), so the numeric uid/gid
# entries and the dataset ownership are minted here and carried over as
# files (numbered COPY preserves ownership; the OCI runtime resolves
# USER 1736 and supplementary group 1734 from the copied /etc/group).
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS fetcher
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && LEGO_VERSION="v5.10.3" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/lego.tar.gz \
        "https://github.com/go-acme/lego/releases/download/${LEGO_VERSION}/lego_${LEGO_VERSION}_linux_amd64.tar.gz" \
    && tar -xzf /tmp/lego.tar.gz -C /tmp lego \
    && install -m 0755 /tmp/lego /tmp/fetched-lego \
    && rm -f /tmp/lego.tar.gz /tmp/lego \
    && /tmp/fetched-lego --version
RUN groupadd -r -g 1734 dxp4800-ldap \
    && groupadd -r -g 1736 dxp4800-lego \
    && useradd -r -u 1736 -g 1736 -G 1734 -M -s /usr/sbin/nologin dxp4800-lego \
    && mkdir -p /var/lib/lego /lego-out \
    && chmod 0700 /var/lib/lego \
    && chmod 0750 /lego-out \
    && chown 1736:1736 /var/lib/lego \
    && chown 1736:1734 /lego-out

# Stage 2 (rust-builder): compile the static wrapper (pure std, no
# crates, so the build needs no registry access) and run its unit tests
# here — a test failure fails the image build, never the smoke.
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS rust-builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# gcc alone is not enough with --no-install-recommends (the crt
# objects and libc dev symlinks come from libc6-dev, which gcc only
# recommends): without it the host --test link fails with
# "rust-lld: cannot open Scrt1.o". musl-tools covers the musl link.
# Builder toolchain only (never ships); versions float with the base.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        file \
        gcc \
        libc6-dev \
        musl-tools \
    && rm -rf /var/lib/apt/lists/*
# Pinned rustup + toolchain (immutable upstream archives, never a
# floating `stable`): bump both pins together, never one alone.
RUN RUSTUP_VERSION="1.28.2" \
    && RUSTUP_SHA256="20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && printf '%s  /tmp/rustup-init\n' "${RUSTUP_SHA256}" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain "1.100.1" \
    && rm -f /tmp/rustup-init
ENV PATH="/root/.cargo/bin:${PATH}"
RUN rustup target add x86_64-unknown-linux-musl
WORKDIR /tmp/wrappers
COPY wrappers/dxp4800-lego.rs wrappers/dxp4800-exec-dns.rs wrappers/cert.rs ./
COPY wrappers/testdata ./testdata/
# Unit tests run at build time (SAN layout, account paths, marker and
# registration JSON shapes, DER fixtures, exec-DNS provider contract):
# green here or no image.
RUN rustc --edition 2021 --test -O -o /tmp/lego-unit-test dxp4800-lego.rs \
    && /tmp/lego-unit-test \
    && rustc --edition 2021 --test -O -o /tmp/exec-dns-unit-test dxp4800-exec-dns.rs \
    && /tmp/exec-dns-unit-test \
    && rustc --edition 2021 -O --target x86_64-unknown-linux-musl \
        -C linker=musl-gcc \
        -o /tmp/fetched-wrapper dxp4800-lego.rs \
    && rustc --edition 2021 -O --target x86_64-unknown-linux-musl \
        -C linker=musl-gcc \
        -o /tmp/fetched-exec-dns dxp4800-exec-dns.rs \
    && if file /tmp/fetched-wrapper | grep -q 'dynamically linked'; then echo "wrapper is dynamically linked" >&2; exit 1; fi \
    && if file /tmp/fetched-exec-dns | grep -q 'dynamically linked'; then echo "exec-dns helper is dynamically linked" >&2; exit 1; fi \
    && rm -f /tmp/lego-unit-test /tmp/exec-dns-unit-test

# Stage 3 (runtime): distroless + lego + wrapper + exec-DNS helper +
# CA bundle only. No shell, no apt, no curl/openssl/procps, and no
# shadow (passwd) at all, so CVE-2026-150246 needs no waiver here. CA
# freshness follows base-distroless.pin (Renovate-tracked with the
# FROM line). The exec-DNS helper is CI-only: lego invokes it solely
# when DXP4800_LEGO_DNS=exec (never rendered from site.yaml);
# production DNS-01 uses the Cloudflare provider and never execs it.
FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=fetcher /tmp/fetched-lego /usr/local/bin/lego
COPY --from=rust-builder /tmp/fetched-wrapper /usr/local/sbin/dxp4800-lego
COPY --from=rust-builder /tmp/fetched-exec-dns /usr/local/bin/dxp4800-exec-dns
# Identity + dataset ownership minted by the fetcher (numeric; the shell
# is gone so there is no name resolution at runtime, only uid/gid).
COPY --from=fetcher /etc/passwd /etc/group /etc/
COPY --from=fetcher --chown=1736:1736 /var/lib/lego /var/lib/lego
COPY --from=fetcher --chown=1736:1734 /lego-out /lego-out
# Least privilege: the issuer runs as uid 1736 (non-root, supplementary
# group 1734 so the LDAP reader traverses the output dir). No
# capabilities: DNS-01 binds nothing (outbound HTTPS only).
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-lego.app.yaml /app-contract/app.yaml

# Numeric uid: the primary gid (1736) resolves from the copied
# /etc/passwd and the supplementary group 1734 from the copied
# /etc/group, exactly as the OCI runtime did for the shell image.
USER 1736
# No ports: DNS-01 needs no inbound listener.
# No in-container liveness probe: issuance state is file-based.
# Liveness is the Quadlet unit (Restart=always) plus the build-time
# --smoke proof (version + SAN render + P-384 + ARI + token shape).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-lego"]
