FROM golang:1.23-alpine AS go-builder
WORKDIR /src
COPY go.mod verify.go ./
COPY checks ./checks
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vciy-verify ./cmd/vciy-verify

FROM rust:1.83-alpine AS rust-builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release && mkdir -p /out && cp target/release/vciy-verify /out/vciy-verify-rs

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 vciy
LABEL org.opencontainers.image.title="vciy-verify" \
      org.opencontainers.image.description="Multi-authority CVE triage precedence, CISA KEV routing, and OpenVEX/VDR receipt verifier (https://vciy.com/verify | https://vciy.com/leaderboard)" \
      org.opencontainers.image.url="https://vciy.com/verify" \
      org.opencontainers.image.documentation="https://vciy.com/leaderboard" \
      org.opencontainers.image.source="https://github.com/VoxellInc/vciy-verify" \
      org.opencontainers.image.version="0.3.1" \
      org.opencontainers.image.licenses="MIT"
COPY --from=go-builder /out/vciy-verify /usr/local/bin/vciy-verify
COPY --from=rust-builder /out/vciy-verify-rs /usr/local/bin/vciy-verify-rs
COPY README.md LICENSE CITATION.cff /usr/share/doc/vciy-verify/
USER vciy
ENTRYPOINT ["/usr/local/bin/vciy-verify"]
