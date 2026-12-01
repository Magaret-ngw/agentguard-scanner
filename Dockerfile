# ---------------------------------------------------------------------------
# AgentGuard – image du moteur d'analyse (API + CLI + Trivy + Syft)
#
# Leçon de l'attaque TeamPCP (mars 2026) : Trivy lui-même a été compromis via
# des tags et des images « latest » modifiés. Donc ici :
#   * versions ÉPINGLÉES (jamais "latest"),
#   * binaires officiels téléchargés depuis les releases GitHub,
#   * empreinte SHA-256 vérifiée (valeurs figées via --build-arg, sinon
#     fichier checksums de la release),
#   * image finale sans outils de compilation, utilisateur non-root.
#
#   docker build -t agentguard:0.3.0 .
#   docker build --build-arg TRIVY_SHA256=<sha> --build-arg SYFT_SHA256=<sha> -t agentguard:0.3.0 .
#   (scripts/pin-tools.sh calcule ces empreintes après vérification)
# ---------------------------------------------------------------------------

ARG PYTHON_IMAGE=python:3.12-slim-bookworm

FROM ${PYTHON_IMAGE} AS tools
ARG TRIVY_VERSION=0.71.0
ARG SYFT_VERSION=1.57.1
ARG TRIVY_SHA256=""
ARG SYFT_SHA256=""
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
# Trivy 0.69.4, 0.69.5 et 0.69.6 sont piégés (CVE-2026-33634) : on refuse de les construire
RUN case "${TRIVY_VERSION}" in 0.69.4|0.69.5|0.69.6) echo "Trivy ${TRIVY_VERSION} est compromis" >&2; exit 1;; esac
RUN set -eu; \
    case "${TARGETARCH}" in amd64) T_ARCH=Linux-64bit; S_ARCH=linux_amd64;; arm64) T_ARCH=Linux-ARM64; S_ARCH=linux_arm64;; *) exit 1;; esac; \
    base_t="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    base_s="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"; \
    curl --proto "=https" --tlsv1.2 --retry 5 --retry-delay 2 --retry-all-errors -fsSLO "${base_t}/trivy_${TRIVY_VERSION}_${T_ARCH}.tar.gz"; \
    curl --proto "=https" --tlsv1.2 --retry 5 --retry-delay 2 --retry-all-errors -fsSLO "${base_t}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    curl --proto "=https" --tlsv1.2 --retry 5 --retry-delay 2 --retry-all-errors -fsSLO "${base_s}/syft_${SYFT_VERSION}_${S_ARCH}.tar.gz"; \
    curl --proto "=https" --tlsv1.2 --retry 5 --retry-delay 2 --retry-all-errors -fsSLO "${base_s}/syft_${SYFT_VERSION}_checksums.txt"; \
    if [ -n "${TRIVY_SHA256}" ]; then echo "${TRIVY_SHA256}  trivy_${TRIVY_VERSION}_${T_ARCH}.tar.gz" | sha256sum -c -; \
    else grep " trivy_${TRIVY_VERSION}_${T_ARCH}.tar.gz\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; fi; \
    if [ -n "${SYFT_SHA256}" ]; then echo "${SYFT_SHA256}  syft_${SYFT_VERSION}_${S_ARCH}.tar.gz" | sha256sum -c -; \
    else grep " syft_${SYFT_VERSION}_${S_ARCH}.tar.gz\$" "syft_${SYFT_VERSION}_checksums.txt" | sha256sum -c -; fi; \
    tar -xzf "trivy_${TRIVY_VERSION}_${T_ARCH}.tar.gz" trivy; \
    tar -xzf "syft_${SYFT_VERSION}_${S_ARCH}.tar.gz" syft; \
    install -m 0755 trivy syft /usr/local/bin/; \
    trivy --version && syft version

FROM ${PYTHON_IMAGE} AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY agentguard_scanner ./agentguard_scanner
RUN pip install --no-cache-dir --prefix=/install ".[server]"

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="AgentGuard" \
      org.opencontainers.image.description="Analyse des dépendances logicielles : SBOM (Syft), vulnérabilités (Trivy, OSV), typosquatting, dependency confusion" \
      org.opencontainers.image.version="0.3.0"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    AGENTGUARD_DB=/data/agentguard.db \
    AGENTGUARD_CACHE=/tmp/agentguard-cache \
    AGENTGUARD_TRIVY_CACHE=/cache/trivy \
    HOME=/home/agentguard
RUN groupadd --system --gid 10001 agentguard \
    && useradd --system --uid 10001 --gid agentguard --create-home agentguard \
    && mkdir -p /data /cache/trivy && chown -R agentguard:agentguard /data /cache
COPY --from=tools /usr/local/bin/trivy /usr/local/bin/syft /usr/local/bin/
COPY --from=build /install /usr/local
USER 10001:10001
WORKDIR /work
VOLUME ["/data", "/cache"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3).status==200 else 1)" || exit 1
# Par défaut : l'API. Pour la CLI : docker run ... agentguard agentguard --project /work --pretty
CMD ["uvicorn", "agentguard_scanner.api:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
