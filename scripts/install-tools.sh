#!/usr/bin/env bash
# Installe Trivy et Syft (versions épinglées, empreintes vérifiées) dans $1 (défaut ~/.local/bin).
# Utilisé par la GitHub Action ; refuse les versions de Trivy connues comme piégées.
set -euo pipefail
DEST="${1:-$HOME/.local/bin}"
TRIVY_VERSION="${TRIVY_VERSION:-0.71.0}"
SYFT_VERSION="${SYFT_VERSION:-1.57.1}"
case "$TRIVY_VERSION" in 0.69.4|0.69.5|0.69.6) echo "Trivy $TRIVY_VERSION est compromis (CVE-2026-33634)" >&2; exit 1;; esac
case "$(uname -m)" in x86_64) T=Linux-64bit; S=linux_amd64;; aarch64|arm64) T=Linux-ARM64; S=linux_arm64;; *) echo "architecture non gérée" >&2; exit 1;; esac
mkdir -p "$DEST"; tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT; cd "$tmp"
# Nouvelles tentatives sur toute erreur (coupure, 403/5xx passagers des serveurs de GitHub)
get() { curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors -o "$(basename "$1")" "$1" \
          || { echo "::error title=install-tools::téléchargement impossible : $1" >&2; return 1; }; }
get "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${T}.tar.gz"
get "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"
get "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_${S}.tar.gz"
get "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt"
if [ -n "${TRIVY_SHA256:-}" ]; then echo "${TRIVY_SHA256}  trivy_${TRIVY_VERSION}_${T}.tar.gz" | sha256sum -c -
else grep " trivy_${TRIVY_VERSION}_${T}.tar.gz\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; fi
if [ -n "${SYFT_SHA256:-}" ]; then echo "${SYFT_SHA256}  syft_${SYFT_VERSION}_${S}.tar.gz" | sha256sum -c -
else grep " syft_${SYFT_VERSION}_${S}.tar.gz\$" "syft_${SYFT_VERSION}_checksums.txt" | sha256sum -c -; fi
tar -xzf "trivy_${TRIVY_VERSION}_${T}.tar.gz" trivy && tar -xzf "syft_${SYFT_VERSION}_${S}.tar.gz" syft
install -m 0755 trivy syft "$DEST/"
"$DEST/trivy" --version | head -1; "$DEST/syft" version | head -2
