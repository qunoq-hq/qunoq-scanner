# Build: docker build -t qunoq-scanner .
# Run:   docker run --rm -v "$PWD:/src" -w /src qunoq-scanner qunoq scan .
FROM rust:1-bookworm AS build
WORKDIR /build
COPY . .
RUN cargo build --release --locked -p qunoq-cli

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 qunoq
COPY --from=build /build/target/release/qunoq /usr/local/bin/qunoq
LABEL org.opencontainers.image.title="qunoq-scanner" \
      org.opencontainers.image.description="Post-quantum cryptography scanner for code, binaries, container images and TLS/SSH endpoints" \
      org.opencontainers.image.source="https://github.com/qunoq-hq/qunoq-scanner" \
      org.opencontainers.image.licenses="Apache-2.0"
USER qunoq
WORKDIR /src
# No ENTRYPOINT, so CI systems (GitLab, Azure, Jenkins) can run their own shell in this image.
CMD ["qunoq", "--help"]
