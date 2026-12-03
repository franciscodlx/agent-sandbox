# cargo-deny para auditar la cadena de suministro en local (ADR 0012); en el CI lo corre su action.
# Binario estático publicado por EmbarkStudios, verificado por SHA-256 antes de instalarlo.
# Parte de la imagen de Rust: cargo-deny ejecuta `cargo metadata` con el toolchain del proyecto.
FROM rust:1.100-slim-bookworm
ARG CARGO_DENY=0.22.3
ARG CARGO_DENY_SHA256_AARCH64=7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d
ARG CARGO_DENY_SHA256_X86_64=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
RUN rustup toolchain install 1.100 --profile minimal && rustup default 1.100 \
 && apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; arch="$(uname -m)"; \
    case "$arch" in \
      aarch64) sum="$CARGO_DENY_SHA256_AARCH64" ;; \
      x86_64) sum="$CARGO_DENY_SHA256_X86_64" ;; \
      *) echo "arquitectura sin binario de cargo-deny: $arch" >&2; exit 1 ;; \
    esac; \
    name="cargo-deny-$CARGO_DENY-$arch-unknown-linux-musl"; \
    curl -sSfL -o /tmp/deny.tgz "https://github.com/EmbarkStudios/cargo-deny/releases/download/$CARGO_DENY/$name.tar.gz"; \
    echo "$sum  /tmp/deny.tgz" | sha256sum -c -; \
    tar -xzf /tmp/deny.tgz -C /tmp; \
    install -m 0755 "/tmp/$name/cargo-deny" /usr/local/bin/cargo-deny; \
    rm -rf /tmp/deny.tgz "/tmp/$name"
WORKDIR /work
ENTRYPOINT ["cargo-deny"]
