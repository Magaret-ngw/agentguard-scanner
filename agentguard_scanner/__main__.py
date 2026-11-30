"""Ligne de commande AgentGuard.

    agentguard "pip install reqeusts"                     # contrôle avant installation (JSON)
    agentguard "npm i lodash@4.17.15" --pretty            # affichage lisible
    agentguard --project ./mon-projet --pretty            # analyse complète (Syft + Trivy + OSV)
    agentguard --project . --out rapport/ --fail-on HIGH  # mode CI : JSON + SBOM + SARIF + Markdown
    echo '<json du hook>' | agentguard --hook             # entrée d'un hook Claude Code
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core import scan_command, scan_project
from .report import exit_code, to_markdown, to_sarif

_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "UNKNOWN": "⚪"}


def _pretty(result: dict) -> str:
    lines = []
    if "project" in result:
        s = result["summary"]
        lines.append(f"Projet : {result['project']}")
        lines.append(f"Moteur : {result['engine']}  ·  {s['packages']} dépendances ({result['undeclared_count']} non "
                     f"déclarées)  ·  {s['packages_at_risk']} à risque  ·  {result['scan_ms']} ms")
    else:
        lines.append(f"Commande : {result['command']}  (moteur {result['engine']}, {result['scan_ms']} ms)")
        if not result["is_install"]:
            lines.append("  ce n'est pas une installation de paquet, rien à analyser")
    for f in result.get("project_findings", []) + ([] if "project" in result else result.get("command_findings", [])):
        lines.append(f"⚙️  {_ICON[f['severity']]} {f['severity']:<8} {f['type']:<28} {f['summary'][:110]}")
    for p in sorted(result["packages"], key=lambda p: -len(p["vulns"])):
        v = p.get("resolved_version") or p.get("version") or "?"
        tags = []
        if p.get("cached"):
            tags.append("cache")
        if p.get("declared") is False:
            tags.append("non déclaré")
        gov = (p.get("governance") or {}).get("status")
        if gov:
            tags.append(f"gouvernance : {gov}")
        lines.append(f"\n📦 {p['package']} {v} [{p.get('ecosystem')}]" + (f" ({', '.join(tags)})" if tags else ""))
        if not p["vulns"]:
            lines.append("   ✅ rien de connu")
        for f in p["vulns"][:12]:
            src = "+".join(f.get("detected_by") or [f["source"]])
            if f.get("fixed_in"):
                hint = f"  → corrigé en {', '.join(f['fixed_in'][:2])}"
            elif f.get("suggestion"):
                hint = f"  → utiliser « {f['suggestion']} »"
            else:
                hint = ""
            lines.append(f"   {_ICON.get(f['severity'], '⚪')} {f['severity']:<8} {f['type']:<22} {f['id']:<22} "
                         f"{f['summary'][:70]}{hint}  [{src}]")
        if len(p["vulns"]) > 12:
            lines.append(f"   … {len(p['vulns']) - 12} autres")
        for e in p.get("errors", []):
            lines.append(f"   ⚠️  {e}")
    for e in result.get("errors", []):
        lines.append(f"⚠️  {e}")
    return "\n".join(lines)


def _load_policy(path: str | None) -> dict | None:
    path = path or os.environ.get("AGENTGUARD_POLICY")
    if path and Path(path).exists():
        return json.loads(Path(path).read_text(encoding="utf-8"))
    for candidate in ("agentguard-policy.json", ".agentguard.json"):
        if Path(candidate).exists():
            return json.loads(Path(candidate).read_text(encoding="utf-8"))
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentguard", description="AgentGuard – analyse des dépendances logicielles")
    ap.add_argument("command", nargs="?", help="commande d'installation à analyser")
    ap.add_argument("--project", help="analyser un dossier complet (Syft + Trivy + OSV)")
    ap.add_argument("--hook", action="store_true", help="lire l'entrée JSON d'un hook PreToolUse sur stdin")
    ap.add_argument("--cwd", help="dossier courant (pour pip install -r requirements.txt)")
    ap.add_argument("--budget", type=float, default=1.8, help="budget de temps (s) pour une commande")
    ap.add_argument("--policy", help="fichier JSON de politique (paquets internes...)")
    ap.add_argument("--no-imports", action="store_true", help="ne pas analyser les imports du code source")
    ap.add_argument("--no-tools", action="store_true", help="ne pas utiliser Trivy / Syft")
    ap.add_argument("--out", help="dossier où écrire report.json, sbom.cdx.json, report.sarif, summary.md")
    ap.add_argument("--fail-on", default=None, help="code de sortie 1 si gravité >= seuil (CRITICAL, HIGH, MEDIUM, LOW)")
    ap.add_argument("--pretty", action="store_true", help="affichage lisible au lieu du JSON")
    args = ap.parse_args(argv)
    policy = _load_policy(args.policy)

    if args.project:
        result = scan_project(args.project, use_tools=not args.no_tools, policy=policy,
                              include_imports=not args.no_imports)
    else:
        command, cwd = args.command, args.cwd
        if args.hook:
            event = json.load(sys.stdin)
            command = (event.get("tool_input") or {}).get("command", "")
            cwd = cwd or event.get("cwd")
        if not command:
            ap.error("donner une commande, --hook ou --project")
        result = scan_command(command, cwd=cwd, budget_s=args.budget, policy=policy, use_tools=not args.no_tools)

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        sbom = result.pop("sbom", None)
        if sbom:
            (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")
        (out / "report.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "report.sarif").write_text(json.dumps(to_sarif(result), ensure_ascii=False, indent=2), encoding="utf-8")
        md = to_markdown(result) if "summary" in result else ""
        (out / "summary.md").write_text(md, encoding="utf-8")
        if os.environ.get("GITHUB_STEP_SUMMARY") and md:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                fh.write(md)
    else:
        result.pop("sbom", None) if args.pretty else None

    print(_pretty(result) if args.pretty else json.dumps(result, ensure_ascii=False, indent=2))
    return exit_code(result, args.fail_on)


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)  # n'attend pas d'éventuelles requêtes réseau en retard
