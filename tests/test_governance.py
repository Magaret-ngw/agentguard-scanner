"""Tests de la gouvernance (authentification, hiérarchie, audit) et de l'API."""

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from agentguard_scanner import api, core, sources
from agentguard_scanner.governance import (AuthError, Governance, PermissionDenied, hash_password, totp,
                                           verify_password, verify_totp)

PWD = "correct-horse-battery"


def pkg(name="leftpad-x", severity="HIGH", type_="vulnerability", version="1.0.0", eco="npm"):
    return {"package": name, "ecosystem": eco, "version": version, "resolved_version": version,
            "vulns": [{"id": "X-1", "type": type_, "severity": severity, "summary": "test"}]}


@pytest.fixture
def g():
    gov = Governance(":memory:")
    gov.create_user("root", "admin", PWD)
    gov.create_user("dev", "developer", PWD, actor="root")
    gov.create_user("lead", "lead", PWD, actor="root")
    sec = gov.create_user("rssi", "security_officer", PWD, actor="root")
    gov.create_user("claude", "agent", actor="root")
    gov._totp = {"rssi": sec["totp_secret"]}
    return gov


# --------------------------------------------------------- authentification

def test_password_hashing():
    h = hash_password(PWD)
    assert h.startswith("scrypt$") and PWD not in h
    assert verify_password(PWD, h) and not verify_password("wrong-password!!", h)
    with pytest.raises(ValueError):
        hash_password("court")


def test_totp_rfc6238_vector():
    # vecteur de test officiel RFC 6238 (SHA-1, T=59 s) -> 94287082 sur 8 chiffres
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp(secret, at=59, digits=8) == "94287082"
    assert verify_totp(secret, totp(secret))


def test_login_session_and_lockout(g):
    session = g.login("dev", PWD)
    assert g.authenticate(session["token"])["role"] == "developer"
    for _ in range(5):
        with pytest.raises(AuthError):
            g.login("lead", "mauvais-mot-de-passe")
    with pytest.raises(AuthError, match="verrouillé"):
        g.login("lead", PWD)  # même le bon mot de passe est refusé pendant le verrouillage
    assert any(e["action"] == "auth.failure" for e in g.audit_log())  # les échecs restent journalisés


def test_mfa_required_for_security_officer(g):
    with pytest.raises(AuthError, match="TOTP"):
        g.login("rssi", PWD)
    assert g.login("rssi", PWD, totp(g._totp["rssi"]))["role"] == "security_officer"


def test_agent_cannot_login_with_password_and_uses_service_token(g):
    with pytest.raises(AuthError):
        g.login("claude", "")
    tok = g.issue_service_token("claude", actor="root", label="hook Claude Code")
    assert tok["token"].startswith("agk_")
    assert g.authenticate(tok["token"])["role"] == "agent"
    with pytest.raises(PermissionDenied):
        g.issue_service_token("claude", actor="dev")


# ---------------------------------------------------- hiérarchie de validation

def test_required_role_grows_with_risk(g):
    assert g.evaluate(pkg(severity="LOW"))["status"] == "ok"
    assert g.evaluate(pkg(severity="MEDIUM"))["required_role"] == "developer"
    assert g.evaluate(pkg(severity="HIGH"))["required_role"] == "lead"
    assert g.evaluate(pkg(severity="CRITICAL"))["required_role"] == "security_officer"
    assert g.evaluate({**pkg(severity="LOW"), "level": "élevé"})["required_role"] == "lead"  # niveau de Donia prioritaire


def test_approval_workflow_and_separation_of_duties(g):
    p = pkg(severity="HIGH")
    req = g.request_approval(p, "claude", "l'agent veut installer leftpad-x")
    assert req["created"] and req["required_role"] == "lead"
    with pytest.raises(PermissionDenied, match="agent"):
        g.decide(req["request_id"], "claude", True, "je m'auto-valide")
    with pytest.raises(PermissionDenied, match="validée par"):
        g.decide(req["request_id"], "dev", True, "un développeur ne suffit pas")
    g.decide(req["request_id"], "lead", True, "faille non exploitable dans notre usage, ticket SEC-42")
    st = g.evaluate(p)
    assert st["status"] == "approved" and st["approved_by"] == "lead"
    # la validation vaut pour CETTE version uniquement
    assert g.evaluate(pkg(severity="HIGH", version="2.0.0"))["status"] == "approval_required"


def test_cannot_approve_own_request(g):
    req = g.request_approval(pkg(severity="MEDIUM"), "dev")
    with pytest.raises(PermissionDenied, match="propre demande"):
        g.decide(req["request_id"], "dev", True, "je valide ma propre demande")


def test_security_officer_must_confirm_with_totp(g):
    req = g.request_approval(pkg(severity="CRITICAL"), "claude")
    with pytest.raises(AuthError):
        g.decide(req["request_id"], "rssi", True, "risque accepté pour la démo")
    g.decide(req["request_id"], "rssi", True, "risque accepté pour la démo", totp(g._totp["rssi"]))


def test_malware_can_never_be_approved_even_by_admin(g):
    st = g.evaluate(pkg(severity="CRITICAL", type_="malware"))
    assert st["status"] == "forbidden"
    assert g.request_approval(pkg(severity="CRITICAL", type_="malware"), "claude")["created"] is False


def test_allow_and_deny_rules(g):
    with pytest.raises(PermissionDenied):
        g.add_rule("allow", "npm", "leftpad-x", reason="usage validé", actor="lead")
    g.add_rule("deny", "npm", "leftpad-x", reason="abandonné par l'auteur", actor="rssi")
    assert g.evaluate(pkg(severity="LOW"))["status"] == "denylisted"


# ------------------------------------------------------------- audit chaîné

def test_audit_chain_detects_tampering(g):
    g.request_approval(pkg(), "claude")
    assert g.verify_audit()["valid"]
    g._conn.execute("UPDATE audit SET details='{\"falsifié\": true}' WHERE seq=2")
    res = g.verify_audit()
    assert res["valid"] is False and res["broken_at"] == 2


# --------------------------------------------------------------------- API

@pytest.fixture
def client(g, monkeypatch, tmp_path):
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(sources, "fetch_registry", lambda ref, timeout=1.5: sources.RegistryInfo(False))
    monkeypatch.setattr(sources, "query_osv", lambda ref, version, timeout=1.5: [])
    monkeypatch.setattr(sources, "query_osv_ids", lambda ref, version, timeout=1.5: [])
    monkeypatch.setattr(sources, "query_osv_batch", lambda refs, timeout=30.0: [[] for _ in refs])
    api.set_governance(g)
    return TestClient(api.app)


def _login(client, user):
    return {"Authorization": "Bearer " + client.post("/auth/login", json={"username": user, "password": PWD}).json()["token"]}


def test_api_requires_authentication(client):
    assert client.get("/health").status_code == 200
    assert client.post("/scan/command", json={"command": "pip install reqeusts"}).status_code == 401
    assert client.post("/auth/login", json={"username": "dev", "password": "nope-nope-nope"}).status_code == 401


def test_api_agent_scan_creates_request_and_lead_approves(client, g):
    agent = {"Authorization": "Bearer " + g.issue_service_token("claude", actor="root")["token"]}
    r = client.post("/scan/command", json={"command": "pip install reqeusts", "use_tools": False}, headers=agent)
    assert r.status_code == 200
    p = r.json()["packages"][0]
    assert p["governance"]["status"] == "approval_required" and p["governance"]["created"]
    rid = p["governance"]["request_id"]
    # l'agent ne peut ni lister ni valider
    assert client.get("/requests", headers=agent).status_code == 403
    lead = _login(client, "lead")
    assert client.post(f"/requests/{rid}/approve", json={"justification": "faux positif vérifié à la main"},
                       headers=lead).status_code == 200
    assert client.get("/audit", headers=lead).status_code == 403  # réservé au RSSI


def test_api_project_upload_and_zip_slip_protection(client):
    dev = _login(client, "dev")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("requirements.txt", "reqeusts\n")
    r = client.post("/scan/project?sarif=true", files={"file": ("p.zip", buf.getvalue(), "application/zip")}, headers=dev)
    assert r.status_code == 200 and r.json()["packages"][0]["package"] == "reqeusts"
    assert r.json()["sarif"]["version"] == "2.1.0"
    evil = io.BytesIO()
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("../../etc/evil.txt", "x")
    r = client.post("/scan/project", files={"file": ("e.zip", evil.getvalue(), "application/zip")}, headers=dev)
    assert r.status_code == 400 and "interdit" in r.json()["detail"]
