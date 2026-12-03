# Imagen de producción del agent-sandbox: binario en una base distroless, usuario sin privilegios (ADR 0012).
FROM rust:1.100-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sandbox-server \
 && cp target/release/agent-sandbox /usr/local/bin/agent-sandbox

# Runtimes de lenguaje (ADR 0011): descargados y verificados contra runtimes/runtimes.lock.
FROM debian:bookworm-slim AS runtimes
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*
COPY runtimes/runtimes.lock /src/runtimes/runtimes.lock
COPY scripts/fetch-runtimes.sh /src/scripts/fetch-runtimes.sh
RUN /src/scripts/fetch-runtimes.sh /opt/agent-sandbox/runtimes \
 && rm -rf /opt/agent-sandbox/runtimes/.cache

# Directorios del proceso, con dueño, preparados aquí: la imagen final no tiene shell.
FROM debian:bookworm-slim AS layout
RUN mkdir -p /layout/var/lib/agent-sandbox /layout/etc/agent-sandbox \
 && chown 10001:10001 /layout/var/lib/agent-sandbox

# Final (ADR 0012): distroless con glibc, raíces de CA y nada más (sin shell, sin gestor de
# paquetes, sin utilidades): si algo escapara del motor no encontraría con qué seguir.
# Fijada por digest; actualizarla es un cambio deliberado.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=layout /layout/ /
COPY --from=build /usr/local/bin/agent-sandbox /usr/local/bin/agent-sandbox
COPY --from=runtimes /opt/agent-sandbox/runtimes /opt/agent-sandbox/runtimes
# Mismo uid que la imagen anterior (los volúmenes existentes siguen siendo suyos); sin entrada en
# /etc/passwd no hace falta: el proceso solo necesita un uid sin privilegios.
USER 10001:10001
ENV SANDBOX_CONFIG=/etc/agent-sandbox/sandbox.toml \
    SANDBOX_LISTEN=0.0.0.0:7700 \
    LOG_FORMAT=json
EXPOSE 7700
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD ["agent-sandbox", "healthcheck"]
ENTRYPOINT ["agent-sandbox"]
CMD ["serve"]
