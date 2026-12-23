# syntax=docker/dockerfile:1

# --- build : construit la wheel du projet et de ses dépendances -------------
FROM docker.io/library/python:3.13-slim AS build

# Version du paquet, fournie par la CI (le contexte de build n'inclut pas .git).
ARG VERSION=0.0.0
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore \
    SETUPTOOLS_SCM_PRETEND_VERSION=${VERSION}
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels .

# --- runtime ------------------------------------------------------------------
FROM docker.io/library/python:3.13-slim

ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="mcp-smb" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="Serveur MCP filesystem vers SMB avec délégation Kerberos S4U2Proxy"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-index --find-links=/wheels mcp-smb \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin mcp \
 && install -d -o root -g mcp -m 0750 /etc/mcp

# Configuration : variables MCP_SMB_* et/ou /etc/mcp/config.yaml (facultatif).
# Le keytab est monté à l'exécution, jamais copié dans l'image :
#   -v ./svc-mcp.keytab:/etc/mcp/svc-mcp.keytab:ro
ENV MCP_SMB_SERVER_HOST=0.0.0.0 \
    MCP_SMB_KERBEROS_KEYTAB=/etc/mcp/svc-mcp.keytab
USER 10001
EXPOSE 8000
ENTRYPOINT ["mcp-smb"]
