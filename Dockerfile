# Toolchain only. Sources and build outputs use separate mounts.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS cpython
FROM rust:1.100.1-trixie@sha256:81a87d0b3d296888fc77f27fa8cd09a17b211a77f029254cbd6e67d148ec4539 AS builder
WORKDIR /workspace
COPY rust-toolchain.toml /tmp/qlens/rust-toolchain.toml
COPY scripts/builder.env /tmp/qlens/builder.env
RUN set -eu; . /tmp/qlens/builder.env; \
    rustup component add rustfmt clippy; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) nextest_url="$NEXTEST_URL_AMD64"; nextest_sha="$NEXTEST_SHA256_AMD64"; \
             deny_url="$DENY_URL_AMD64"; deny_sha="$DENY_SHA256_AMD64"; \
             deny_target="x86_64-unknown-linux-musl" ;; \
      arm64) nextest_url="$NEXTEST_URL_ARM64"; nextest_sha="$NEXTEST_SHA256_ARM64"; \
             deny_url="$DENY_URL_ARM64"; deny_sha="$DENY_SHA256_ARM64"; \
             deny_target="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl --fail --location --proto '=https' --proto-redir '=https' -sS "$nextest_url" -o "$tmp/nextest.tar.gz"; \
    printf '%s  %s\n' "$nextest_sha" "$tmp/nextest.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/nextest.tar.gz" -C "$tmp" cargo-nextest; \
    install -m 0755 "$tmp/cargo-nextest" /usr/local/cargo/bin/cargo-nextest; \
    curl --fail --location --proto '=https' --proto-redir '=https' -sS "$deny_url" -o "$tmp/deny.tar.gz"; \
    printf '%s  %s\n' "$deny_sha" "$tmp/deny.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/deny.tar.gz" -C "$tmp" "cargo-deny-${DENY_VERSION}-${deny_target}/cargo-deny"; \
    install -m 0755 "$tmp/cargo-deny-${DENY_VERSION}-${deny_target}/cargo-deny" /usr/local/cargo/bin/cargo-deny; \
    rm -rf "$tmp"; \
    /usr/local/cargo/bin/cargo-nextest --version; \
    /usr/local/cargo/bin/cargo-deny --version; \
    useradd --create-home --uid 10001 builder; \
    mkdir -p /build /usr/local/cargo/registry /usr/local/cargo/advisory-dbs; \
    chown -R builder:builder /build /usr/local/cargo/registry /usr/local/cargo/advisory-dbs
COPY --from=cpython /usr/local/ /usr/local/
COPY .python-version /tmp/qlens/.python-version
RUN ldconfig && test "$(python3 -I -c 'import platform, ssl, sqlite3; print(platform.python_version())')" = "$(cat /tmp/qlens/.python-version)"
ENV CARGO_TARGET_DIR=/build
USER builder
