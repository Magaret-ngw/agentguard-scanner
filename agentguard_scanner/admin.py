"""Administration locale de la gouvernance (sans passer par l'API).

    python -m agentguard_scanner.admin --db data/agentguard.db create-user alice admin
    python -m agentguard_scanner.admin --db data/agentguard.db service-token claude-code --as alice
    python -m agentguard_scanner.admin --db data/agentguard.db requests
    python -m agentguard_scanner.admin --db data/agentguard.db audit --verify
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from .governance import ROLES, Governance


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentguard-admin")
    ap.add_argument("--db", default="data/agentguard.db")
    ap.add_argument("--policy", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user", help="créer un compte (le 1er compte doit être admin)")
    cu.add_argument("username")
    cu.add_argument("role", choices=ROLES)
    cu.add_argument("--as", dest="actor", help="administrateur qui crée le compte")
    st = sub.add_parser("service-token", help="jeton pour l'agent IA ou la CI")
    st.add_argument("username")
    st.add_argument("--as", dest="actor", required=True)
    st.add_argument("--label", default="")
    rq = sub.add_parser("requests", help="demandes de validation")
    rq.add_argument("--status", default="pending")
    au = sub.add_parser("audit", help="journal d'audit")
    au.add_argument("--verify", action="store_true")
    au.add_argument("--limit", type=int, default=30)
    sub.add_parser("users")
    args = ap.parse_args(argv)
    g = Governance.from_files(args.db, args.policy)

    if args.cmd == "create-user":
        if g.user_count() == 0 and args.role != "admin":
            print("le premier compte doit être un administrateur", file=sys.stderr)
            return 2
        if g.user_count() and not args.actor:
            print("préciser l'administrateur qui crée le compte : --as <admin>", file=sys.stderr)
            return 2
        password = None
        if args.role != "agent":
            password = getpass.getpass("Mot de passe (12 caractères min.) : ")
            if password != getpass.getpass("Confirmer : "):
                print("les mots de passe ne correspondent pas", file=sys.stderr)
                return 2
        info = g.create_user(args.username, args.role, password, actor=args.actor if g.user_count() else None)
        print(json.dumps(info, indent=2, ensure_ascii=False))
        if info.get("totp_uri"):
            print("\n➡ Enregistrez ce lien dans une application d'authentification (Google Authenticator, "
                  "Microsoft Authenticator, Aegis...). Il ne sera plus affiché.")
    elif args.cmd == "service-token":
        print(json.dumps(g.issue_service_token(args.username, args.actor, args.label), indent=2))
    elif args.cmd == "requests":
        print(json.dumps(g.list_requests(None if args.status == "all" else args.status), indent=2, ensure_ascii=False))
    elif args.cmd == "audit":
        print(json.dumps(g.verify_audit() if args.verify else g.audit_log(args.limit), indent=2, ensure_ascii=False))
    elif args.cmd == "users":
        print(json.dumps(g.list_users(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
