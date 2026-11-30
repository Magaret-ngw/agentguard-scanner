"""Exports du résultat : SARIF 2.1.0 (onglet Security de GitHub), Markdown
(résumé de CI / commentaire de pull request) et code de sortie pour la CI."""

from __future__ import annotations

from typing import Optional

from . import __version__

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "UNKNOWN": "note"}
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0", "UNKNOWN": "1.0"}
_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "UNKNOWN": "⚪"}
_TYPE_LABEL = {
    "vulnerability": "Vulnérabilité connue", "malware": "Paquet malveillant", "typosquat": "Typosquatting",
    "unknown_package": "Paquet inexistant (slopsquatting)", "unknown_version": "Version inexistante",
    "new_package": "Paquet très récent", "install_script": "Script d'installation",
    "dependency_confusion": "Dependency confusion", "dependency_confusion_config": "Configuration à risque (confusion)",
    "internal_name_unclaimed": "Nom interne non réservé", "unclaimed_dependency": "Dépendance introuvable publiquement",
    "undeclared_dependency": "Dépendance non déclarée",
}


def _location(pkg: dict) -> tuple[str, int]:
    if pkg.get("found_in"):
        return pkg["found_in"][0].lstrip("/"), 1
    imp = (pkg.get("imports") or {}).get("locations") or []
    if imp:
        loc = imp[0].split("#")[0]
        path, _, line = loc.rpartition(":")
        if path and line.isdigit():
            return path, int(line)
        return loc, 1
    return ("requirements.txt" if pkg.get("ecosystem") == "PyPI" else "package.json"), 1


def to_sarif(result: dict) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for pkg in result.get("packages", []):
        uri, line = _location(pkg)
        version = pkg.get("resolved_version") or pkg.get("version") or "?"
        for v in pkg.get("vulns", []):
            rule_id = v["id"] if v["source"] != "agentguard" else f"agentguard/{v['type']}"
            rules.setdefault(rule_id, {
                "id": rule_id,
                "name": _TYPE_LABEL.get(v["type"], v["type"]),
                "shortDescription": {"text": (v.get("summary") or rule_id)[:120]},
                "helpUri": v.get("url") or "https://osv.dev",
                "properties": {"security-severity": _SECURITY_SEVERITY[v["severity"]],
                               "tags": ["security", "supply-chain", v["type"]]},
            })
            fix = f" Version corrigée : {', '.join(v['fixed_in'])}." if v.get("fixed_in") else ""
            results.append({
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[v["severity"]],
                "message": {"text": f"{pkg['package']}@{version} [{v['severity']}] {v.get('summary', '')}{fix}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
                "partialFingerprints": {"agentguard/v1": f"{pkg['ecosystem']}:{pkg['package']}:{version}:{rule_id}"},
            })
    for f in result.get("project_findings", []):
        rule_id = f"agentguard/{f['type']}"
        rules.setdefault(rule_id, {"id": rule_id, "name": _TYPE_LABEL.get(f["type"], f["type"]),
                                   "shortDescription": {"text": f["summary"][:120]},
                                   "properties": {"security-severity": _SECURITY_SEVERITY[f["severity"]]}})
        path, _, line = (f.get("file") or "requirements.txt").rpartition(":")
        uri, ln = (path, int(line)) if line.isdigit() else (f.get("file") or "requirements.txt", 1)
        results.append({"ruleId": rule_id, "level": _SARIF_LEVEL[f["severity"]], "message": {"text": f["summary"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": ln}}}]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgentGuard", "version": __version__,
                                "informationUri": "https://github.com/", "rules": list(rules.values())}},
            "results": results,
        }],
    }


def to_markdown(result: dict, max_rows: int = 40) -> str:
    s = result.get("summary") or {}
    sev = s.get("by_severity", {})
    lines = [
        "## 🛡️ AgentGuard – analyse des dépendances",
        "",
        f"**{s.get('packages', 0)}** dépendances analysées · **{s.get('packages_at_risk', 0)}** à risque · "
        f"moteur `{result.get('engine')}` · {result.get('scan_ms', 0) / 1000:.1f} s",
        "",
        " · ".join(f"{_ICON[k]} {k} : **{sev.get(k, 0)}**" for k in SEVERITIES[:4]),
        "",
    ]
    rows = []
    for p in result.get("packages", []):
        for v in p.get("vulns", []):
            rows.append((SEVERITIES.index(v["severity"]), p, v))
    rows.sort(key=lambda r: r[0])
    if rows:
        lines += ["| | Paquet | Problème | Détail | Correctif |", "|---|---|---|---|---|"]
        for _, p, v in rows[:max_rows]:
            version = p.get("resolved_version") or p.get("version") or ""
            fix = ", ".join(v.get("fixed_in") or []) or (f"→ `{v['suggestion']}`" if v.get("suggestion") else "")
            summary = (v.get("summary") or "").replace("|", "\\|")[:110]
            lines.append(f"| {_ICON[v['severity']]} | `{p['package']}@{version}` | {_TYPE_LABEL.get(v['type'], v['type'])} "
                         f"| {summary} | {fix} |")
        if len(rows) > max_rows:
            lines.append(f"\n… et {len(rows) - max_rows} autres (voir le rapport JSON / SARIF).")
    for f in result.get("project_findings", []):
        lines.append(f"\n{_ICON[f['severity']]} **{_TYPE_LABEL.get(f['type'], f['type'])}** : {f['summary']}")
    if result.get("errors"):
        lines += ["", "<details><summary>Avertissements</summary>", ""] + [f"- {e}" for e in result["errors"]] + ["</details>"]
    return "\n".join(lines) + "\n"


def exit_code(result: dict, fail_on: Optional[str]) -> int:
    """1 si au moins un problème atteint le seuil ``fail_on`` (ex. HIGH)."""
    if not fail_on or fail_on.upper() == "NONE":
        return 0
    threshold = SEVERITIES.index(fail_on.upper())
    found = [v for p in result.get("packages", []) for v in p.get("vulns", [])] + result.get("project_findings", [])
    return 1 if any(SEVERITIES.index(v["severity"]) <= threshold for v in found if v["severity"] != "UNKNOWN") else 0
