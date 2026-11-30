"""Exemple de branchement du scanner dans un hook PreToolUse de Claude Code.

⚠️ Ce fichier sert seulement à tester le bloc Scanner de bout en bout.
Le vrai hook est la partie d'Axel et le vrai scoring celle de Donia :
ici le scoring est « faux, en dur », comme prévu pour la beta.

Configuration (.claude/settings.json du projet) :

    {
      "hooks": {
        "PreToolUse": [
          {"matcher": "Bash",
           "hooks": [{"type": "command",
                      "command": "python3 /chemin/agentguard-scanner/examples/hook_demo.py"}]}
        ]
      }
    }
"""

import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard_scanner import scan_command  # noqa: E402

JOURNAL = Path(__file__).resolve().parents[1] / "journal.jsonl"  # lu par Streamlit


def fake_score(pkg: dict) -> tuple[int, str]:
    """Scoring provisoire (à remplacer par le module de Donia)."""
    weights = {"CRITICAL": 60, "HIGH": 35, "MEDIUM": 15, "LOW": 5, "UNKNOWN": 5}
    score = min(100, sum(weights[v["severity"]] for v in pkg["vulns"]))
    level = "critique" if score >= 70 else "élevé" if score >= 40 else "modéré" if score >= 15 else "faible"
    return score, level


def main() -> None:
    event = json.load(sys.stdin)
    if event.get("tool_name") != "Bash":
        return
    result = scan_command(event.get("tool_input", {}).get("command", ""), cwd=event.get("cwd"))
    if not result["is_install"]:
        return  # pas une installation : on laisse passer sans rien dire

    decision, reasons = "allow", []
    for pkg in result["packages"]:
        pkg["score"], pkg["level"] = fake_score(pkg)
        pkg["decision"] = {"critique": "deny", "élevé": "ask"}.get(pkg["level"], "allow")
        if pkg["decision"] != "allow":
            top = sorted(pkg["vulns"], key=lambda v: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].index(v["severity"]))[:3]
            reasons.append(f"{pkg['package']} ({pkg['level']}, {pkg['score']}/100) : " + " ; ".join(v["summary"] for v in top))
            hint = next((v.get("suggestion") for v in pkg["vulns"] if v.get("suggestion")), None)
            if hint:
                reasons.append(f"→ vouliez-vous installer « {hint} » ?")
        if pkg["decision"] == "deny" or (pkg["decision"] == "ask" and decision == "allow"):
            decision = pkg["decision"]

    with JOURNAL.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"time": datetime.now().isoformat(timespec="seconds"), "decision": decision, **result},
                            ensure_ascii=False) + "\n")

    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": "AgentGuard : " + (" | ".join(reasons) or "aucun risque connu"),
    }}, ensure_ascii=False))


if __name__ == "__main__":
    main()
