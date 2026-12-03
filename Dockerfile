# Imagen de producción del agent-sandbox: binario estático en una base mínima, usuario sin privilegios.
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

FROM debian:bookworm-slim
# Raíces de CA: el cliente del MCP Gateway (rustls) verifica TLS con el almacén del sistema.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home-dir /var/lib/agent-sandbox sandbox \
 && mkdir -p /var/lib/agent-sandbox /etc/agent-sandbox \
 && chown sandbox /var/lib/agent-sandbox
COPY --from=build /usr/local/bin/agent-sandbox /usr/local/bin/agent-sandbox
COPY --from=runtimes /opt/agent-sandbox/runtimes /opt/agent-sandbox/runtimes
USER sandbox
ENV SANDBOX_CONFIG=/etc/agent-sandbox/sandbox.toml \
    SANDBOX_LISTEN=0.0.0.0:7700 \
    LOG_FORMAT=json
EXPOSE 7700
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD ["agent-sandbox", "healthcheck"]
ENTRYPOINT ["agent-sandbox"]
CMD ["serve"]
