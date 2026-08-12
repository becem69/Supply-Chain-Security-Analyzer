# --- build stage ---
FROM rust:1.86-slim AS builder
RUN apt-get update && apt-get install -y protobuf-compiler pkg-config libssl-dev perl make build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY build.rs ./
COPY proto ./proto
COPY src ./src
RUN cargo build --release

# --- runtime stage ---
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/secret-scanner /app/secret-scanner
EXPOSE 50052
ENTRYPOINT ["/app/secret-scanner"]
