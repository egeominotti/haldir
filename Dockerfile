# syntax=docker/dockerfile:1

FROM rust:1.98-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY crates ./crates

RUN cargo build --release --locked -p haldir-cli \
    && chmod 0755 /build/target/release/haldir

FROM gcr.io/distroless/cc-debian12:nonroot

USER 65532:65532

COPY --from=builder /build/target/release/haldir /usr/local/bin/haldir

EXPOSE 8080 2222 9090 9091

ENTRYPOINT ["/usr/local/bin/haldir"]
CMD ["run", "--config", "/etc/haldir/haldir.toml"]
