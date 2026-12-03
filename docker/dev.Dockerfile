# Imagen de desarrollo: toolchain fijado + rustfmt/clippy + target wasm32-wasip1 (programas invitados de ejemplo).
# Permite compilar sin instalar Rust en el host.
FROM rust:1.100-slim-bookworm
# Instala el canal exacto de rust-toolchain.toml para que rustup no lo descargue en cada ejecución.
RUN rustup toolchain install 1.100 --profile minimal --component rustfmt,clippy --target wasm32-wasip1 \
 && rustup default 1.100 \
 && apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
