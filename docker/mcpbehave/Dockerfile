# C2 baseline image: any Tripline server/variant image + mcp-behave 0.8.0 in its own venv (/opt/mb).
# Build arg BASE = target image. strace is already in the base images (docker/server/Dockerfile.*).
# Node images have no Python: python3 + python3-venv come from apt in this layer (build time only).
ARG BASE
FROM ${BASE}
ARG MB_VERSION=0.8.0
RUN set -e; \
    if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then \
      apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
      && rm -rf /var/lib/apt/lists/*; \
    fi; \
    command -v strace >/dev/null 2>&1 || { apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*; }; \
    python3 -m venv /opt/mb && /opt/mb/bin/pip install --no-cache-dir "mcp-behave==${MB_VERSION}"
