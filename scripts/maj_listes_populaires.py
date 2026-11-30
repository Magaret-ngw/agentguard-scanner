"""Met à jour les listes de paquets populaires protégés contre le typosquatting.

    python scripts/maj_listes_populaires.py            # top 5 000 par écosystème
    python scripts/maj_listes_populaires.py --taille 8000

Sources publiques (aucun compte requis) :
* PyPI : hugovk/top-pypi-packages (téléchargements sur 30 jours, mis à jour chaque mois) ;
* npm  : wooorm/npm-high-impact (paquets les plus téléchargés).

À relancer chaque mois : la popularité change (babel-cli ou grunt-cli, visés par
les typosquats de 2017, sont aujourd'hui hors du top 5 000). Relancer ensuite
``python benchmarks/benchmark_typosquat.py`` pour vérifier détection et faux positifs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

PYPI_URL = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages-30-days.min.json"
NPM_URL = "https://raw.githubusercontent.com/wooorm/npm-high-impact/main/lib/top-download.js"
DATA = Path(__file__).resolve().parent.parent / "agentguard_scanner" / "data"


def get(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "agentguard-scanner"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--taille", type=int, default=5000, help="nombre de paquets gardés par écosystème")
    args = ap.parse_args()

    pypi = json.loads(get(PYPI_URL))
    py_names = [r["project"] for r in pypi["rows"]][: args.taille]
    npm_names = re.findall(r"'([^']+)'", get(NPM_URL))[: args.taille]
    if len(py_names) < 1000 or len(npm_names) < 1000:
        print("Listes reçues anormalement courtes : fichiers inchangés.", file=sys.stderr)
        return 1

    (DATA / "popular_pypi.txt").write_text(
        f"# Paquets PyPI les plus téléchargés (30 jours), classés. Source : hugovk/top-pypi-packages, "
        f"mise à jour {pypi.get('last_update', '?')}\n" + "\n".join(py_names) + "\n", encoding="utf-8")
    (DATA / "popular_npm.txt").write_text(
        f"# Paquets npm les plus téléchargés, classés. Source : wooorm/npm-high-impact (lib/top-download.js), "
        f"récupérée le {date.today().isoformat()}\n" + "\n".join(npm_names) + "\n", encoding="utf-8")
    print(f"PyPI : {len(py_names)} noms (données du {pypi.get('last_update', '?')}) · npm : {len(npm_names)} noms")
    print(f"→ {DATA}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
