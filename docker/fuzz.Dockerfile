# Imagen de fuzzing (ADR 0012): cargo-fuzz necesita nightly (-Z sanitizer). Fijada por fecha para
# que una corrida sea reproducible; el resto del proyecto sigue en el toolchain estable fijado.
FROM rust:1.100-slim-bookworm
ARG NIGHTLY=nightly-2026-12-01
ARG CARGO_FUZZ=0.13.1
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/* \
 # cargo-fuzz se compila con el estable (sus dependencias fijadas no compilan en nightly recientes);
 # nightly solo compila los objetivos.
 && cargo install cargo-fuzz --version "$CARGO_FUZZ" --locked \
 && rm -rf /usr/local/cargo/registry \
 && rustup toolchain install "$NIGHTLY" --profile minimal \
 && rustup default "$NIGHTLY"
# Gana sobre el rust-toolchain.toml del proyecto (1.100), que rustup encontraría en /work.
ENV RUSTUP_TOOLCHAIN=$NIGHTLY
WORKDIR /work/fuzz
