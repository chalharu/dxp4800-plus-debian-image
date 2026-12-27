# Versity S3 Gateway (posix backend) for the site's S3 endpoint.
#
# Version: upstream VersityGW v1.12.0 (GitHub release tarball, sha256
# pinned below and verified at build time). The gateway translates S3
# to a posix filesystem whose top-level subdirectories are buckets —
# exactly the layout of the existing tank mirror target it serves.
# TLS terminates here (lego bundle via /tls-le/versitygw, combined
# leaf+chain assembled loud-fail by the entrypoint). No plaintext
# listener, no WebUI, no extra admin port: the only socket is :443.
#
# Distroless runtime: the final stage is gcr.io/distroless/static with
# only the upstream versitygw binary, the static wrapper binary (a Rust
# port of the old shell entrypoint, pure std, no shell/python3/openssl/
# curl) and the CA bundle. TLS/X.509 read-backs the shell did via
# openssl(1) (SAN, expiry, key-match, chain load) live in the wrapper's
# pure-DER parser (wrappers/cert.rs). The S3 round-trip half of the old
# in-image --smoke moved to the CI host side (build-tool-images.sh
# drives the stdlib SigV4 client against the serving container); the
# offline half (version + bundle assert + chain assembly) stays in the
# image. See base-distroless.pin for the CA-freshness contract.

# Stage 1 (fetcher): upstream versitygw tarball + gateway identity.
# The distroless final stage has no useradd(8), so the numeric uid/gid
# entries and the dataset ownership are minted here and carried over as
# files (numbered COPY preserves ownership; the OCI runtime resolves
# USER 1732 and supplementary group 1734 from the copied /etc/group).
FROM docker.io/library/debian:forky-slim@sha256:bb5ddb306e3f22778718ecf5a431d5238d01301ff307429a3f0ca9f3fbd0015c AS fetcher
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && VGW_VERSION="v1.12.0" \
    && VGW_SHA256="15b44981a0e50e3c96eaa44c416b396a12122fe3f625e71f2db1c26cf36d508e" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
        -o /tmp/versitygw.tar.gz \
        "https://github.com/versity/versitygw/releases/download/${VGW_VERSION}/versitygw_${VGW_VERSION}_Linux_x86_64.tar.gz" \
    && printf '%s  /tmp/versitygw.tar.gz\n' "${VGW_SHA256}" | sha256sum -c - \
    && tar -xzf /tmp/versitygw.tar.gz -C /tmp "versitygw_${VGW_VERSION}_Linux_x86_64/versitygw" \
    && install -m 0755 "/tmp/versitygw_${VGW_VERSION}_Linux_x86_64/versitygw" /tmp/fetched-versitygw \
    && rm -rf /tmp/versitygw.tar.gz "/tmp/versitygw_${VGW_VERSION}_Linux_x86_64" \
    && /tmp/fetched-versitygw --version
RUN groupadd -r -g 1734 dxp4800-tls \
    && groupadd -r -g 1732 dxp4800-versitygw \
    && useradd -r -u 1732 -g 1732 -G 1734 -M -s /usr/sbin/nologin dxp4800-versitygw \
    && mkdir -p /data /var/lib/versitygw /tls-le \
    && chown 1732:1732 /data /var/lib/versitygw \
    && chmod 0700 /data /var/lib/versitygw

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
COPY wrappers/Cargo.toml wrappers/Cargo.lock ./
COPY wrappers/dxp4800-lego.rs wrappers/dxp4800-versitygw.rs wrappers/dxp4800-exec-dns.rs wrappers/cert.rs ./
COPY wrappers/testdata ./testdata/
# The wrappers are a real Cargo crate with no dependencies, so the
# whole build works with no registry access (--offline): unit tests
# (DER fixtures, pin shape) and the static binary come from cargo —
# green here or no image.
RUN cargo test --offline --locked \
    && RUSTFLAGS="-C linker=musl-gcc" cargo build --offline --locked --release \
        --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/dxp4800-versitygw /tmp/fetched-wrapper \
    && if file /tmp/fetched-wrapper | grep -q 'dynamically linked'; then echo "wrapper is dynamically linked" >&2; exit 1; fi

# Stage 3 (runtime): distroless + versitygw + wrapper + CA bundle only.
# No shell, no python3, no openssl/curl, and no shadow (passwd) at all,
# so CVE-2026-150246 needs no waiver here. CA freshness follows
# base-distroless.pin (Renovate-tracked with the FROM line).
FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=fetcher /tmp/fetched-versitygw /usr/local/bin/versitygw
COPY --from=rust-builder /tmp/fetched-wrapper /usr/local/sbin/dxp4800-versitygw
# Identity + dataset ownership minted by the fetcher (numeric; the shell
# is gone so there is no name resolution at runtime, only uid/gid).
COPY --from=fetcher /etc/passwd /etc/group /etc/
COPY --from=fetcher --chown=1732:1732 /data /data
COPY --from=fetcher --chown=1732:1732 /var/lib/versitygw /var/lib/versitygw
COPY --from=fetcher /tls-le /tls-le
# Least privilege: the gateway runs as uid 1732 (non-root). Port 443 is
# bound via NET_BIND_SERVICE, not via root (same isolation proof shape as
# the LDAP image: non-root without the cap is denied). Supplementary
# group 1734 lets the gateway read the lego-published 0640 group-1734
# bundle without ever seeing the Cloudflare token (mounted only in lego).
# Contract bundle (alpha.16 contract separation): the host reads this
# from the digest-pinned image and generates units without hardcoding apps.
COPY dxp4800-versitygw.app.yaml /app-contract/app.yaml

# Numeric uid: the primary gid (1732) resolves from the copied
# /etc/passwd and the supplementary group 1734 from the copied
# /etc/group, exactly as the OCI runtime did for the shell image.
USER 1732
EXPOSE 443
# TLS-only port: :443 is the only listener (no 7070 anywhere); plain
# HTTP on it gets a 400 TLS-only refusal, never S3.
# No in-container liveness probe: the entry probe is a TLS-verified S3
# read-back through the committed DNAT. Liveness is the Quadlet unit
# (Restart=always) plus the build-time proofs (offline --smoke plus the
# host-side TLS + S3 PUT/GET/LIST/DELETE round-trip + negatives).
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/sbin/dxp4800-versitygw"]
