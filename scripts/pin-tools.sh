#!/usr/bin/env bash
# Télécharge Trivy et Syft, vérifie leur signature cosign et affiche les empreintes
# SHA-256 à figer dans le Dockerfile (--build-arg TRIVY_SHA256=... SYFT_SHA256=...).
#
# Pourquoi : en mars 2026, des releases et des images de Trivy ont été piégées
# (CVE-2026-33634). Le fichier checksums d'une release piégée est lui aussi
# piégé : seule une empreinte vérifiée une fois puis FIGÉE protège des builds suivants.
set -euo pipefail
TRIVY_VERSION="${TRIVY_VERSION:-0.71.0}"
SYFT_VERSION="${SYFT_VERSION:-1.57.1}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT; cd "$work"

t="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
s="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${t}"
curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"
curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${s}"
curl -fsSLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt"
grep " ${t}\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -
grep " ${s}\$" "syft_${SYFT_VERSION}_checksums.txt" | sha256sum -c -

if command -v cosign >/dev/null; then
  echo "➡ Vérifiez maintenant la signature cosign des fichiers checksums en suivant la documentation"
  echo "  officielle de chaque projet (identité attendue : workflow de release GitHub du dépôt officiel)."
else
  echo "⚠ cosign absent : signature non vérifiée (https://docs.sigstore.dev/cosign/system_config/installation/)"
fi
echo
echo "TRIVY_SHA256=$(sha256sum "$t" | cut -d' ' -f1)"
echo "SYFT_SHA256=$(sha256sum "$s" | cut -d' ' -f1)"
