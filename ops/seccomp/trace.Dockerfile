# Imagen SOLO para medir syscalls (scripts/seccomp-trace.sh): el binario y los runtimes de la
# imagen de producción sobre Debian con strace. Nunca se despliega.
ARG APP=agent-sandbox:dev
FROM ${APP} AS app
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends strace ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=app /usr/local/bin/agent-sandbox /usr/local/bin/agent-sandbox
COPY --from=app /opt/agent-sandbox /opt/agent-sandbox
RUN mkdir -p /var/lib/agent-sandbox /etc/agent-sandbox /trace \
 && chown 10001 /var/lib/agent-sandbox /trace
