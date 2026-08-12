# --- build stage ---
FROM debian:bookworm AS builder
RUN apt-get update && apt-get install -y \
    cmake build-essential \
    libgrpc++-dev libprotobuf-dev protobuf-compiler-grpc \
    pkg-config git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY CMakeLists.txt ./
COPY proto ./proto
COPY src ./src
RUN mkdir build && cd build && cmake .. && cmake --build . -j$(nproc)

# --- runtime stage: same base image as the builder (not -slim), so
# system library versions are guaranteed to match exactly and avoid
# gRPC/protobuf symbol-version mismatches between build and runtime ---
FROM debian:bookworm
RUN apt-get update && apt-get install -y \
    libgrpc++1.51 libprotobuf32 libssl3 libc-ares2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/build/cicd_analyzer /app/cicd_analyzer
EXPOSE 50053
ENTRYPOINT ["/app/cicd_analyzer"]
