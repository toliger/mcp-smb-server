# syntax=docker/dockerfile:1

# --- build : construit la wheel du projet et de ses dépendances -------------
FROM docker.io/library/python:3.13-slim AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels .

# --- runtime ------------------------------------------------------------------
FROM docker.io/library/python:3.13-slim

LABEL org.opencontainers.image.title="mcp-smb" \
      org.opencontainers.image.description="Serveur MCP filesystem vers SMB avec délégation Kerberos S4U2Proxy"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    MCP_SMB_CONFIG=/etc/mcp/config.yaml

RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-index --find-links=/wheels mcp-smb \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin mcp \
 && install -d -o root -g mcp -m 0750 /etc/mcp

# config.yaml et le keytab sont montés à l'exécution, jamais copiés dans l'image :
#   -v ./config.yaml:/etc/mcp/config.yaml:ro
#   -v ./svc-mcp.keytab:/etc/mcp/svc-mcp.keytab:ro
# Dans config.yaml, server.host doit valoir 0.0.0.0 pour écouter hors du conteneur.
USER 10001
EXPOSE 8000
ENTRYPOINT ["mcp-smb"]
