# --- build stage ---
FROM rust:1-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin webhook-ingester

# --- runtime stage ---
# distroless/cc: glibc present (default gnu target, no musl cross-compile), runs as
# nonroot, no shell/package manager — small attack surface, ~20MB.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /build/target/release/webhook-ingester /webhook-ingester
EXPOSE 8080
ENTRYPOINT ["/webhook-ingester"]
