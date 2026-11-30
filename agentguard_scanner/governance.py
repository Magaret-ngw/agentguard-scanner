"""Gouvernance : authentification, hiérarchie de validation et journal d'audit.

Problème traité : un agent IA (ou un développeur pressé) ne doit pas pouvoir
s'auto-autoriser l'installation d'un paquet à risque. AgentGuard impose :

* **Authentification directe** de chaque humain (mot de passe haché scrypt +
  double facteur TOTP obligatoire pour les rôles sensibles, verrouillage après
  5 échecs) et des **jetons de service** pour l'agent IA et la CI.
* **Hiérarchie de validation** : plus le risque est élevé, plus le rôle requis
  pour valider est haut (développeur < lead < RSSI < admin).
* **Séparation des tâches** : on ne valide jamais sa propre demande, et le
  rôle ``agent`` ne peut que demander, jamais valider.
* **Malware jamais autorisable**, même par un administrateur.
* **Validations limitées** au paquet + version exacts, avec date d'expiration.
* **Journal d'audit chaîné** (chaque entrée contient l'empreinte SHA-256 de la
  précédente) : toute modification a posteriori est détectée.

Uniquement la bibliothèque standard (sqlite3, hashlib, hmac, secrets).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

ROLES = ["agent", "viewer", "developer", "lead", "security_officer", "admin"]
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
ROLE_LABELS = {
    "agent": "Agent IA / CI (jeton de service)", "viewer": "Lecteur", "developer": "Développeur",
    "lead": "Responsable technique", "security_officer": "RSSI / sécurité", "admin": "Administrateur",
}

DEFAULT_POLICY = {
    # qui peut valider selon la gravité maximale trouvée par le scanner
    "approval_rules": {"LOW": None, "UNKNOWN": "developer", "MEDIUM": "developer",
                       "HIGH": "lead", "CRITICAL": "security_officer"},
    # même logique avec le niveau calculé par le moteur de scoring (Donia), prioritaire s'il est présent
    "level_rules": {"faible": None, "modéré": "developer", "élevé": "lead", "critique": "security_officer"},
    "malware_never_allowed": True,
    "approval_ttl_days": 30,
    "require_totp_roles": ["security_officer", "admin"],
    "session_ttl_hours": 8,
    "service_token_ttl_days": 90,
    "max_failed_logins": 5,
    "lockout_minutes": 15,
    "internal_packages": [],
    "internal_scopes": [],
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY, role TEXT NOT NULL, pw_hash TEXT, totp_secret TEXT,
    active INTEGER NOT NULL DEFAULT 1, failed INTEGER NOT NULL DEFAULT 0, locked_until REAL,
    created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, kind TEXT NOT NULL,
    label TEXT, expires_at REAL NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ecosystem TEXT, name TEXT, version TEXT,
    requester TEXT, reason TEXT, max_severity TEXT, level TEXT, findings TEXT,
    required_role TEXT, status TEXT NOT NULL, decided_by TEXT, justification TEXT,
    created_at TEXT NOT NULL, decided_at TEXT);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ecosystem TEXT, name TEXT, version TEXT,
    approved_by TEXT, justification TEXT, request_id INTEGER, expires_at REAL, created_at TEXT);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT CHECK(kind IN ('allow','deny')),
    ecosystem TEXT, name TEXT, version TEXT, reason TEXT, added_by TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT, action TEXT NOT NULL,
    details TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""


class AuthError(Exception):
    """Identifiants invalides, jeton expiré, compte verrouillé..."""


class PermissionDenied(Exception):
    """Rôle insuffisant ou action interdite par la politique."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: Optional[datetime] = None) -> str:
    return (dt or _now()).isoformat(timespec="seconds")


# ----------------------------------------------------------- mots de passe

_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("mot de passe trop court (12 caractères minimum)")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return f"scrypt${_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        test = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), dklen=32, n=int(n), r=int(r), p=int(p))
        return hmac.compare_digest(test.hex(), dk)
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------ TOTP RFC 6238

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, at: Optional[float] = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at if at is not None else time.time()) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    now = time.time()
    return any(hmac.compare_digest(totp(secret, now + i * 30), (code or "").strip()) for i in range(-window, window + 1))


def totp_uri(secret: str, username: str, issuer: str = "AgentGuard") -> str:
    return f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}&digits=6&period=30"


# ------------------------------------------------------------- gouvernance

class Governance:
    def __init__(self, db_path: str = "agentguard.db", policy: Optional[dict] = None):
        self.policy = {**DEFAULT_POLICY, **(policy or {})}
        self.policy["approval_rules"] = {**DEFAULT_POLICY["approval_rules"], **(policy or {}).get("approval_rules", {})}
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL") if db_path != ":memory:" else None
        self._conn.executescript(_SCHEMA)
        self._lock = threading.RLock()

    @classmethod
    def from_files(cls, db_path: str, policy_path: Optional[str] = None) -> "Governance":
        policy = json.loads(Path(policy_path).read_text(encoding="utf-8")) if policy_path and Path(policy_path).exists() else None
        return cls(db_path, policy)

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------ audit
    def _audit(self, conn: sqlite3.Connection, actor: Optional[str], action: str, details: dict) -> None:
        row = conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        ts = _iso()
        payload = json.dumps(details, sort_keys=True, ensure_ascii=False)
        digest = hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{payload}".encode()).hexdigest()
        conn.execute("INSERT INTO audit(ts, actor, action, details, prev_hash, hash) VALUES (?,?,?,?,?,?)",
                     (ts, actor, action, payload, prev, digest))

    def audit_log(self, limit: int = 200) -> list[dict]:
        rows = self._conn.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [{**dict(r), "details": json.loads(r["details"] or "{}")} for r in rows]

    def verify_audit(self) -> dict:
        """Recalcule la chaîne : détecte toute ligne modifiée, supprimée ou insérée."""
        prev = "0" * 64
        rows = self._conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        for r in rows:
            expected = hashlib.sha256(f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['details']}".encode()).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != expected:
                return {"valid": False, "broken_at": r["seq"], "entries": len(rows)}
            prev = r["hash"]
        return {"valid": True, "entries": len(rows), "head": prev}

    # ------------------------------------------------------------ utilisateurs
    def user_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, username: str, role: str, password: Optional[str] = None, actor: Optional[str] = None) -> dict:
        if role not in ROLE_RANK:
            raise ValueError(f"rôle inconnu : {role} (attendu : {', '.join(ROLES)})")
        if actor is not None:
            self.require_role(actor, "admin")
        if role != "agent" and not password:
            raise ValueError("un compte humain doit avoir un mot de passe")
        totp_secret = new_totp_secret() if role in self.policy["require_totp_roles"] else None
        with self._tx() as c:
            if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise ValueError(f"l'utilisateur {username} existe déjà")
            c.execute("INSERT INTO users(username, role, pw_hash, totp_secret, created_at) VALUES (?,?,?,?,?)",
                      (username, role, hash_password(password) if password else None, totp_secret, _iso()))
            self._audit(c, actor or "bootstrap", "user.create", {"username": username, "role": role})
        out = {"username": username, "role": role}
        if totp_secret:
            out["totp_secret"] = totp_secret
            out["totp_uri"] = totp_uri(totp_secret, username)
        return out

    def get_user(self, username: str) -> Optional[dict]:
        r = self._conn.execute("SELECT username, role, active, totp_secret IS NOT NULL AS has_totp, created_at "
                               "FROM users WHERE username=?", (username,)).fetchone()
        return dict(r) if r else None

    def list_users(self) -> list[dict]:
        rows = self._conn.execute("SELECT username, role, active, created_at FROM users ORDER BY username").fetchall()
        return [dict(r) for r in rows]

    def set_active(self, username: str, active: bool, actor: str) -> None:
        self.require_role(actor, "admin")
        if username == actor:
            raise PermissionDenied("un administrateur ne peut pas désactiver son propre compte")
        with self._tx() as c:
            c.execute("UPDATE users SET active=? WHERE username=?", (int(active), username))
            c.execute("DELETE FROM tokens WHERE username=?", (username,)) if not active else None
            self._audit(c, actor, "user.activate" if active else "user.deactivate", {"username": username})

    # ------------------------------------------------------- authentification
    def login(self, username: str, password: str, totp_code: Optional[str] = None) -> dict:
        error: Optional[str] = None  # levée APRÈS le commit pour que l'échec reste journalisé
        with self._tx() as c:
            u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if u is None or not u["active"] or u["role"] == "agent":
                self._audit(c, username, "auth.failure", {"reason": "compte inconnu ou inactif"})
                error = "identifiants invalides"
            elif u["locked_until"] and u["locked_until"] > time.time():
                self._audit(c, username, "auth.locked", {})
                error = "compte temporairement verrouillé après trop d'échecs"
            else:
                ok = verify_password(password, u["pw_hash"] or "")
                if ok and u["totp_secret"]:
                    ok = bool(totp_code) and verify_totp(u["totp_secret"], totp_code)
                if not ok:
                    failed = u["failed"] + 1
                    locked = time.time() + self.policy["lockout_minutes"] * 60 \
                        if failed >= self.policy["max_failed_logins"] else None
                    c.execute("UPDATE users SET failed=?, locked_until=? WHERE username=?",
                              (0 if locked else failed, locked, username))
                    self._audit(c, username, "auth.failure", {"locked": bool(locked)})
                    error = "identifiants invalides" + (" (code TOTP requis)" if u["totp_secret"] and not totp_code else "")
                else:
                    c.execute("UPDATE users SET failed=0, locked_until=NULL WHERE username=?", (username,))
                    token = secrets.token_urlsafe(32)
                    expires = time.time() + self.policy["session_ttl_hours"] * 3600
                    c.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?)",
                              (hashlib.sha256(token.encode()).hexdigest(), username, "session", None, expires, _iso()))
                    self._audit(c, username, "auth.login", {"mfa": bool(u["totp_secret"])})
        if error:
            raise AuthError(error)
        return {"token": token, "expires_at": _iso(datetime.fromtimestamp(expires, timezone.utc)),
                "username": username, "role": u["role"]}

    def issue_service_token(self, username: str, actor: str, label: str = "") -> dict:
        """Jeton longue durée pour l'agent IA ou la CI (créé par un admin)."""
        self.require_role(actor, "admin")
        u = self.get_user(username)
        if not u:
            raise ValueError(f"utilisateur inconnu : {username}")
        token = "agk_" + secrets.token_urlsafe(32)
        expires = time.time() + self.policy["service_token_ttl_days"] * 86400
        with self._tx() as c:
            c.execute("INSERT INTO tokens VALUES (?,?,?,?,?,?)",
                      (hashlib.sha256(token.encode()).hexdigest(), username, "service", label, expires, _iso()))
            self._audit(c, actor, "token.issue", {"for": username, "label": label})
        return {"token": token, "username": username, "expires_at": _iso(datetime.fromtimestamp(expires, timezone.utc))}

    def authenticate(self, token: str) -> dict:
        if not token:
            raise AuthError("jeton manquant")
        r = self._conn.execute(
            "SELECT t.username, t.kind, t.expires_at, u.role, u.active FROM tokens t JOIN users u USING(username) "
            "WHERE t.token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
        if r is None or not r["active"]:
            raise AuthError("jeton invalide")
        if r["expires_at"] < time.time():
            raise AuthError("jeton expiré")
        return {"username": r["username"], "role": r["role"], "kind": r["kind"]}

    def logout(self, token: str) -> None:
        with self._tx() as c:
            c.execute("DELETE FROM tokens WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def require_role(self, username: str, minimum: str) -> dict:
        u = self.get_user(username)
        if not u or not u["active"]:
            raise PermissionDenied("compte inconnu ou désactivé")
        if ROLE_RANK[u["role"]] < ROLE_RANK[minimum]:
            raise PermissionDenied(f"rôle « {ROLE_LABELS[minimum]} » requis (vous : {ROLE_LABELS[u['role']]})")
        return u

    # ---------------------------------------------------- règles allow / deny
    def add_rule(self, kind: str, ecosystem: str, name: str, version: str = "*", reason: str = "", actor: str = "") -> int:
        self.require_role(actor, "security_officer")
        with self._tx() as c:
            cur = c.execute("INSERT INTO rules(kind, ecosystem, name, version, reason, added_by, created_at) "
                            "VALUES (?,?,?,?,?,?,?)", (kind, ecosystem, name.lower(), version or "*", reason, actor, _iso()))
            self._audit(c, actor, f"rule.{kind}", {"ecosystem": ecosystem, "name": name, "version": version, "reason": reason})
            return cur.lastrowid

    def remove_rule(self, rule_id: int, actor: str) -> None:
        self.require_role(actor, "security_officer")
        with self._tx() as c:
            c.execute("DELETE FROM rules WHERE id=?", (rule_id,))
            self._audit(c, actor, "rule.remove", {"id": rule_id})

    def list_rules(self) -> list[dict]:
        return [dict(r) for r in self._conn.execute("SELECT * FROM rules ORDER BY id").fetchall()]

    def _match_rule(self, kind: str, eco: str, name: str, version: Optional[str]) -> Optional[dict]:
        r = self._conn.execute(
            "SELECT * FROM rules WHERE kind=? AND ecosystem=? AND name=? AND (version='*' OR version=?) LIMIT 1",
            (kind, eco, name.lower(), version or "")).fetchone()
        return dict(r) if r else None

    # ------------------------------------------------ hiérarchie de validation
    def required_role(self, pkg: dict) -> Optional[str]:
        level = pkg.get("level")  # posé par le moteur de scoring s'il est passé avant
        if level and level in self.policy["level_rules"]:
            return self.policy["level_rules"][level]
        sev = next((s for s in ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN", "LOW"]
                    if any(v["severity"] == s for v in pkg.get("vulns", []))), None)
        return self.policy["approval_rules"].get(sev) if sev else None

    @staticmethod
    def _is_malware(pkg: dict) -> bool:
        return any(v["type"] in ("malware", "dependency_confusion") for v in pkg.get("vulns", []))

    def evaluate(self, pkg: dict) -> dict:
        """Statut de gouvernance d'un paquet (ajouté au JSON commun sous ``governance``)."""
        eco, name = pkg["ecosystem"], pkg["package"]
        version = pkg.get("resolved_version") or pkg.get("version")
        deny = self._match_rule("deny", eco, name, version)
        if deny:
            return {"status": "denylisted", "rule": deny, "required_role": None}
        if self._is_malware(pkg) and self.policy["malware_never_allowed"]:
            return {"status": "forbidden", "reason": "malware ou substitution connue : aucune validation possible",
                    "required_role": None}
        allow = self._match_rule("allow", eco, name, version)
        if allow:
            return {"status": "allowlisted", "rule": allow, "required_role": None}
        needed = self.required_role(pkg)
        if needed is None:
            return {"status": "ok", "required_role": None}
        appr = self._conn.execute(
            "SELECT * FROM approvals WHERE ecosystem=? AND name=? AND version=? AND expires_at>? ORDER BY id DESC LIMIT 1",
            (eco, name.lower(), version or "", time.time())).fetchone()
        if appr:
            return {"status": "approved", "required_role": needed, "approved_by": appr["approved_by"],
                    "justification": appr["justification"],
                    "expires_at": _iso(datetime.fromtimestamp(appr["expires_at"], timezone.utc))}
        pending = self._conn.execute(
            "SELECT id FROM requests WHERE ecosystem=? AND name=? AND version=? AND status='pending'",
            (eco, name.lower(), version or "")).fetchone()
        return {"status": "approval_required", "required_role": needed,
                "required_role_label": ROLE_LABELS[needed], "request_id": pending["id"] if pending else None}

    def annotate(self, result: dict) -> dict:
        for pkg in result.get("packages", []):
            pkg["governance"] = self.evaluate(pkg)
        return result

    def request_approval(self, pkg: dict, requester: str, reason: str = "") -> dict:
        self.require_role(requester, "agent")
        status = self.evaluate(pkg)
        if status["status"] != "approval_required":
            return {"created": False, **status}
        if status.get("request_id"):
            return {"created": False, "request_id": status["request_id"], **status}
        version = pkg.get("resolved_version") or pkg.get("version") or ""
        sev = next((s for s in ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN", "LOW"]
                    if any(v["severity"] == s for v in pkg.get("vulns", []))), None)
        findings = [{k: v.get(k) for k in ("id", "type", "severity", "summary")} for v in pkg.get("vulns", [])][:30]
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO requests(ecosystem, name, version, requester, reason, max_severity, level, findings, "
                "required_role, status, created_at) VALUES (?,?,?,?,?,?,?,?,?, 'pending', ?)",
                (pkg["ecosystem"], pkg["package"].lower(), version, requester, reason, sev, pkg.get("level"),
                 json.dumps(findings, ensure_ascii=False), status["required_role"], _iso()))
            rid = cur.lastrowid
            self._audit(c, requester, "request.create",
                        {"id": rid, "package": pkg["package"], "version": version, "required_role": status["required_role"]})
        return {"created": True, "request_id": rid, "required_role": status["required_role"]}

    def list_requests(self, status: Optional[str] = "pending") -> list[dict]:
        q = "SELECT * FROM requests" + (" WHERE status=?" if status else "") + " ORDER BY id DESC"
        rows = self._conn.execute(q, (status,) if status else ()).fetchall()
        return [{**dict(r), "findings": json.loads(r["findings"] or "[]")} for r in rows]

    def decide(self, request_id: int, approver: str, approve: bool, justification: str,
               totp_code: Optional[str] = None) -> dict:
        if not justification or len(justification.strip()) < 10:
            raise ValueError("une justification d'au moins 10 caractères est obligatoire")
        with self._tx() as c:
            req = c.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if req is None:
                raise ValueError("demande introuvable")
            if req["status"] != "pending":
                raise ValueError(f"demande déjà traitée ({req['status']})")
            u = c.execute("SELECT * FROM users WHERE username=?", (approver,)).fetchone()
            if u is None or not u["active"]:
                raise PermissionDenied("compte inconnu ou désactivé")
            if u["role"] == "agent":
                raise PermissionDenied("un agent IA ne peut pas valider une installation")
            if approver == req["requester"]:
                raise PermissionDenied("séparation des tâches : impossible de valider sa propre demande")
            if approve and ROLE_RANK[u["role"]] < ROLE_RANK[req["required_role"]]:
                insufficient = True
            else:
                insufficient = False
            if insufficient:
                self._audit(c, approver, "request.denied_insufficient_role", {"id": request_id})
        if insufficient:
            raise PermissionDenied(f"cette demande doit être validée par : {ROLE_LABELS[req['required_role']]}")
        with self._tx() as c:
            # validation « directe » : un rôle sensible confirme avec son code TOTP
            if approve and u["totp_secret"] and not (totp_code and verify_totp(u["totp_secret"], totp_code)):
                raise AuthError("code TOTP requis pour confirmer cette validation")
            status = "approved" if approve else "rejected"
            cur = c.execute("UPDATE requests SET status=?, decided_by=?, justification=?, decided_at=? "
                            "WHERE id=? AND status='pending'", (status, approver, justification, _iso(), request_id))
            if cur.rowcount != 1:  # traitée entre-temps par quelqu'un d'autre
                raise ValueError("demande déjà traitée")
            if approve:
                expires = time.time() + self.policy["approval_ttl_days"] * 86400
                c.execute("INSERT INTO approvals(ecosystem, name, version, approved_by, justification, request_id, "
                          "expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)",
                          (req["ecosystem"], req["name"], req["version"], approver, justification, request_id, expires, _iso()))
            self._audit(c, approver, f"request.{status}",
                        {"id": request_id, "package": req["name"], "version": req["version"], "justification": justification})
        return {"request_id": request_id, "status": status, "decided_by": approver}

    def record_scan(self, actor: str, result: dict) -> None:
        """Trace chaque analyse (qui, quoi, résultat) dans le journal d'audit."""
        summary = [{"package": p["package"], "version": p.get("resolved_version") or p.get("version"),
                    "max": next((s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
                                 if any(v["severity"] == s for v in p.get("vulns", []))), None),
                    "governance": (p.get("governance") or {}).get("status")}
                   for p in result.get("packages", [])][:50]
        with self._tx() as c:
            self._audit(c, actor, "scan", {"target": result.get("command") or result.get("project"),
                                           "packages": summary})
