"""Test réel d'AgentGuard : vrais projets, vraies attaques, rapports à présenter.

    python scripts/test_reel.py                              # projets publics vulnérables + attaques
    python scripts/test_reel.py --projet "C:/chemin/mon-projet"   # + vos propres projets

Ce que fait le script :

1. clone (en lecture seule, sans rien installer ni exécuter) deux applications
   open source VOLONTAIREMENT vulnérables, conçues pour la formation :
   - OWASP NodeGoat (Node.js, avec package-lock.json : dépendances transitives),
   - PyGoat (Django, requirements.txt) ;
2. analyse chacune (Syft + Trivy + OSV + contrôles AgentGuard) et écrit les
   rapports : report.json, sbom.cdx.json, report.sarif, summary.md ;
3. rejoue des commandes d'installation piégées issues d'attaques réelles,
   analysées AVANT installation (rien n'est installé) ;
4. écrit une synthèse : essais-reels/SYNTHESE.md.

Sécurité : les projets clonés ne sont jamais installés ni lancés ; seuls leurs
fichiers de dépendances sont lus. Aucun paquet malveillant n'est téléchargé.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard_scanner import tools  # noqa: E402
from agentguard_scanner.core import scan_command, scan_project  # noqa: E402
from agentguard_scanner.report import to_markdown, to_sarif  # noqa: E402

PUBLIC_PROJECTS = {
    "NodeGoat": "https://github.com/OWASP/NodeGoat.git",
    "PyGoat": "https://github.com/adeyosemanputra/pygoat.git",
}

# Commandes qu'un agent IA pourrait lancer, chacune liée à une attaque réelle
ATTACKS = [
    ("pip install reqeusts", "Faute de frappe / nom inventé par l'IA (slopsquatting)"),
    ("pip install colourama", "Typosquatting de colorama (campagne de 2017)"),
    ("npm install crossenv", "Typosquatting malveillant de cross-env (2017)"),
    ("npm install lodahs", "Typosquatting malveillant de lodash"),
    ("pip install ctx", "Paquet légitime détourné (PyPI, 2022)"),
    ("npm install axios@1.14.1", "Version piégée d'axios (31 mars 2026)"),
    ("npm install flatmap-stream", "Dépendance piégée d'event-stream (2018)"),
    ("pip install --extra-index-url https://pkgs.acme.local/simple acme-billing", "Dependency confusion (pip)"),
    ("pip install requests", "Paquet sain : ne doit RIEN signaler (faux positif)"),
    ("npm install axios", "Version saine d'axios : ne doit RIEN signaler"),
]
POLICY = {"internal_packages": ["acme-*"], "internal_scopes": ["@acme"]}
SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def clone(name: str, url: str, dest: Path) -> str | None:
    target = dest / name
    if not target.exists():
        if not shutil.which("git"):
            print("  git est introuvable : installez Git pour Windows (https://git-scm.com)")
            return None
        print(f"  clonage de {url} ...")
        r = subprocess.run(["git", "clone", "--quiet", "--depth", "1", url, str(target)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode != 0:
            print(f"  échec du clonage : {r.stderr.strip()[:200]}")
            return None
    r = subprocess.run(["git", "-C", str(target), "rev-parse", "--short", "HEAD"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout.strip() or "?"


def write_reports(result: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    sbom = result.pop("sbom", None)
    if sbom:
        (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    (out / "report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "report.sarif").write_text(json.dumps(to_sarif(result), ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "summary.md").write_text(to_markdown(result), encoding="utf-8")


def project_line(name: str, commit: str, res: dict) -> str:
    s = res["summary"]
    sev = s["by_severity"]
    malware = sorted({f"{p['package']}@{p.get('resolved_version') or p.get('version')}"
                      for p in res["packages"] for v in p["vulns"] if v["type"] == "malware"})
    return (f"| {name} | `{commit}` | {res['engine']} | {s['packages']} ({res.get('direct_count', '?')} directes) "
            f"| {s['packages_at_risk']} | {sev['CRITICAL']} / {sev['HIGH']} / {sev['MEDIUM']} "
            f"| {', '.join(malware) or 'aucun'} | {res['undeclared_count']} | {res['scan_ms'] / 1000:.1f} s |")


def attack_verdict(res: dict) -> tuple[str, str]:
    found = [v for p in res["packages"] for v in p["vulns"]]
    if not found:
        return "rien à signaler", "—"
    worst = next(s for s in SEV if any(v["severity"] == s for v in found))
    kinds = sorted({v["type"] for v in found if v["severity"] in ("CRITICAL", "HIGH")} or {v["type"] for v in found})
    return worst, ", ".join(kinds)


def main() -> int:
    ap = argparse.ArgumentParser(description="Test réel d'AgentGuard")
    ap.add_argument("--dossier", default=str(ROOT / "essais-reels"), help="où cloner et écrire les rapports")
    ap.add_argument("--projet", action="append", default=[], help="un de vos projets à analyser (répétable)")
    ap.add_argument("--sans-public", action="store_true", help="ne pas cloner les projets publics")
    a = ap.parse_args()
    dest = Path(a.dossier)
    dest.mkdir(parents=True, exist_ok=True)

    versions = tools.tool_versions()
    print(f"AgentGuard – test réel  ·  Trivy {versions.get('trivy') or 'absent'}  ·  Syft {versions.get('syft') or 'absent'}\n")

    rows = []
    targets: list[tuple[str, Path, str]] = []
    if not a.sans_public:
        for name, url in PUBLIC_PROJECTS.items():
            commit = clone(name, url, dest / "sources")
            if commit:
                targets.append((name, dest / "sources" / name, commit))
    for p in a.projet:
        path = Path(p).expanduser().resolve()
        if path.is_dir():
            targets.append((path.name, path, "local"))
        else:
            print(f"  dossier introuvable : {path}")

    for name, path, commit in targets:
        print(f"Analyse de {name} ...")
        res = scan_project(str(path), policy=POLICY)
        line = project_line(name, commit, res)
        write_reports(res, dest / "rapports" / name)
        rows.append(line)
        s = res["summary"]
        print(f"  {s['packages']} composants, {s['packages_at_risk']} à risque, "
              f"critiques {s['by_severity']['CRITICAL']}, élevées {s['by_severity']['HIGH']}  ({res['scan_ms']} ms)")

    print("\nCommandes piégées, analysées AVANT installation :")
    attack_rows = []
    for cmd, label in ATTACKS:
        t0 = time.monotonic()
        res = scan_command(cmd, policy=POLICY)
        ms = int((time.monotonic() - t0) * 1000)
        worst, kinds = attack_verdict(res)
        print(f"  {worst:<16} {ms:>5} ms  {cmd}")
        attack_rows.append(f"| `{cmd}` | {label} | **{worst}** | {kinds} | {ms} ms | {res['engine']} |")

    md = [
        "# AgentGuard – test réel",
        "",
        f"Date : {time.strftime('%Y-%m-%d %H:%M')} · Trivy {versions.get('trivy') or 'absent'} · "
        f"Syft {versions.get('syft') or 'absent'} · Python {sys.version.split()[0]} · {sys.platform}",
        "",
        "## Projets réels analysés",
        "",
        "| Projet | Commit | Outils | Composants | À risque | Critiques / élevées / moyennes | Malwares | Non déclarées | Durée |",
        "|---|---|---|---|---|---|---|---|---|",
        *rows,
        "",
        "Rapports détaillés (JSON, SBOM CycloneDX, SARIF, Markdown) : dossier `rapports/<projet>/`.",
        "",
        "## Commandes d'installation piégées (analysées avant installation, rien n'est installé)",
        "",
        "| Commande | Attaque réelle imitée | Gravité max. | Détections | Temps | Outils |",
        "|---|---|---|---|---|---|",
        *attack_rows,
        "",
    ]
    (dest / "SYNTHESE.md").write_text("\n".join(md), encoding="utf-8")
    print(f"\nSynthèse : {dest / 'SYNTHESE.md'}")
    print(f"Rapports  : {dest / 'rapports'}")
    return 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    import os
    os._exit(code)
