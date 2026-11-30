"""Démonstration du circuit de validation contre une API AgentGuard qui tourne.

    python scripts/demo_api.py --password "<mot de passe admin>" --totp-secret <SECRET>

<SECRET> = la valeur « secret=... » du lien otpauth:// affiché par l'API à son
premier démarrage. Sans dépendance : bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard_scanner.governance import totp  # noqa: E402

DEMO_PASSWORD = "demo-mot-de-passe-solide"


def call(base: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--admin", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--totp-secret", required=True)
    a = ap.parse_args()
    B = a.url.rstrip("/")

    st, r = call(B, "POST", "/auth/login", {"username": a.admin, "password": a.password, "totp": totp(a.totp_secret)})
    if st != 200:
        print("Connexion admin impossible :", r)
        return 1
    adm = r["token"]
    print("0. Admin connecté (mot de passe + code TOTP)")

    for user, role in (("alice", "developer"), ("bob", "lead")):
        call(B, "POST", "/users", {"username": user, "role": role, "password": DEMO_PASSWORD}, adm)
    call(B, "POST", "/users", {"username": "claude-code", "role": "agent"}, adm)
    agent = call(B, "POST", "/users/claude-code/service-token?label=demo", None, adm)[1]["token"]
    print("   comptes : alice (développeur), bob (responsable technique), claude-code (agent IA)")

    _, r = call(B, "POST", "/scan/command", {"command": "pip install reqeusts"}, agent)
    p = r["packages"][0]
    print(f"1. L'agent veut installer « {p['package']} » -> {p['governance']['status']} "
          f"(rôle requis : {p['governance']['required_role']})")
    for v in p["vulns"][:2]:
        print(f"      {v['severity']:<8} {v['summary'][:90]}")
    rid = p["governance"].get("request_id")

    _, r = call(B, "POST", "/scan/command", {"command": "npm install axios@1.14.1"}, agent)
    g = r["packages"][0]["governance"]
    print(f"2. L'agent veut installer axios@1.14.1 -> {g['status']} : {g.get('reason')}")

    bob = call(B, "POST", "/auth/login", {"username": "bob", "password": DEMO_PASSWORD})[1]["token"]
    alice = call(B, "POST", "/auth/login", {"username": "alice", "password": DEMO_PASSWORD})[1]["token"]
    if rid:
        st, r = call(B, "POST", f"/requests/{rid}/approve", {"justification": "je pense que c'est bon"}, alice)
        print(f"3. alice (développeuse) tente de valider -> {st} {r.get('detail')}")
        st, r = call(B, "POST", f"/requests/{rid}/approve", {"justification": "l'agent s'auto-valide"}, agent)
        print(f"4. l'agent tente de valider lui-même -> {st} {r.get('detail')}")
        st, r = call(B, "POST", f"/requests/{rid}/reject",
                     {"justification": "typosquatting de requests : installer requests"}, bob)
        print(f"5. bob (responsable technique) refuse -> {st} {r.get('status', r.get('detail'))}")
    else:
        print("3-5. demande déjà traitée lors d'une démo précédente (repartir d'une base vide pour rejouer)")

    _, r = call(B, "GET", "/audit/verify", None, adm)
    print(f"6. Journal d'audit : {'intact' if r.get('valid') else 'ALTÉRÉ'} ({r.get('entries')} entrées)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
