"""API REST d'AgentGuard (déployée par Docker / Kubernetes).

Lancement : ``uvicorn agentguard_scanner.api:app --host 0.0.0.0 --port 8000``
Documentation interactive : http://localhost:8000/docs

Variables d'environnement :

* ``AGENTGUARD_DB``          base SQLite de gouvernance (défaut ./data/agentguard.db)
* ``AGENTGUARD_POLICY``      fichier JSON de politique (paquets internes, règles...)
* ``AGENTGUARD_ADMIN_USER`` / ``AGENTGUARD_ADMIN_PASSWORD`` : création du 1er admin
* ``AGENTGUARD_TRIVY_SERVER`` adresse du serveur Trivy (mode client/serveur)
"""

from __future__ import annotations

import io
import os
import shutil
import tempfile
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from . import __version__
from .core import scan_command, scan_project
from .governance import ROLE_LABELS, ROLE_RANK, AuthError, Governance, PermissionDenied
from .report import to_sarif

MAX_UPLOAD_BYTES = int(os.environ.get("AGENTGUARD_MAX_UPLOAD_MB", "50")) * 1024 * 1024
MAX_UNZIPPED_BYTES = 5 * MAX_UPLOAD_BYTES
MAX_ZIP_ENTRIES = 20000

@asynccontextmanager
async def lifespan(_app):
    gov()  # crée la base et le 1er administrateur dès le démarrage
    yield


app = FastAPI(
    lifespan=lifespan,
    title="AgentGuard – moteur d'analyse des dépendances",
    version=__version__,
    description="Analyse des dépendances (Syft, Trivy, OSV), détection typosquatting / dependency confusion, "
                "hiérarchie de validation et journal d'audit.",
)

_gov: Optional[Governance] = None


def gov() -> Governance:
    global _gov
    if _gov is None:
        _gov = Governance.from_files(os.environ.get("AGENTGUARD_DB", "data/agentguard.db"),
                                     os.environ.get("AGENTGUARD_POLICY"))
        admin, pwd = os.environ.get("AGENTGUARD_ADMIN_USER"), os.environ.get("AGENTGUARD_ADMIN_PASSWORD")
        if admin and pwd and _gov.user_count() == 0:
            info = _gov.create_user(admin, "admin", pwd)
            # le secret TOTP n'est montré qu'une fois, dans les logs du 1er démarrage
            print(f"[AgentGuard] administrateur « {admin} » créé. TOTP à enregistrer : {info.get('totp_uri')}", flush=True)
    return _gov


def set_governance(g: Governance) -> None:
    """Pour les tests."""
    global _gov
    _gov = g


@app.exception_handler(AuthError)
async def _auth_error(_, exc: AuthError):
    return JSONResponse(status_code=401, content={"detail": str(exc)})


@app.exception_handler(PermissionDenied)
async def _perm_error(_, exc: PermissionDenied):
    return JSONResponse(status_code=403, content={"detail": str(exc)})


@app.exception_handler(ValueError)
async def _value_error(_, exc: ValueError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


def current_user(authorization: str = Header(default="")) -> dict:
    token = authorization.removeprefix("Bearer ").strip()
    return gov().authenticate(token)


def need(role: str):
    def checker(user: dict = Depends(current_user)) -> dict:
        if ROLE_RANK[user["role"]] < ROLE_RANK[role]:
            raise PermissionDenied(f"rôle « {ROLE_LABELS[role]} » requis")
        return user
    return checker


# ------------------------------------------------------------------ modèles

class LoginIn(BaseModel):
    username: str
    password: str
    totp: Optional[str] = None


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9._-]{3,64}$")
    role: str
    password: Optional[str] = None


class CommandIn(BaseModel):
    command: str = Field(max_length=4000)
    request_approval: bool = True
    reason: str = ""


class DecisionIn(BaseModel):
    justification: str = Field(min_length=10, max_length=2000)
    totp: Optional[str] = None


class RuleIn(BaseModel):
    kind: str = Field(pattern="^(allow|deny)$")
    ecosystem: str = Field(pattern="^(PyPI|npm)$")
    name: str
    version: str = "*"
    reason: str = Field(min_length=5)


# ----------------------------------------------------------------- routes

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.post("/auth/login")
def login(body: LoginIn) -> dict:
    return gov().login(body.username, body.password, body.totp)


@app.post("/auth/logout")
def logout(authorization: str = Header(default="")) -> dict:
    gov().logout(authorization.removeprefix("Bearer ").strip())
    return {"ok": True}


@app.get("/me")
def me(user: dict = Depends(current_user)) -> dict:
    return {**user, "role_label": ROLE_LABELS[user["role"]]}


@app.get("/users")
def users(user: dict = Depends(need("admin"))) -> list:
    return gov().list_users()


@app.post("/users")
def create_user(body: UserIn, user: dict = Depends(need("admin"))) -> dict:
    return gov().create_user(body.username, body.role, body.password, actor=user["username"])


@app.post("/users/{username}/service-token")
def service_token(username: str, label: str = "", user: dict = Depends(need("admin"))) -> dict:
    return gov().issue_service_token(username, actor=user["username"], label=label)


@app.post("/users/{username}/deactivate")
def deactivate(username: str, user: dict = Depends(need("admin"))) -> dict:
    gov().set_active(username, False, actor=user["username"])
    return {"ok": True}


@app.post("/scan/command")
def api_scan_command(body: CommandIn, user: dict = Depends(need("agent"))) -> dict:
    """Utilisé par le hook de l'agent IA : analyse avant installation."""
    g = gov()
    result = g.annotate(scan_command(body.command, policy=g.policy))
    if body.request_approval:
        for pkg in result["packages"]:
            if pkg["governance"]["status"] == "approval_required":
                pkg["governance"].update(g.request_approval(pkg, user["username"], body.reason or body.command))
    g.record_scan(user["username"], result)
    return result


def _safe_extract(data: bytes, dest: Path) -> None:
    """Décompression protégée : chemins (zip-slip), liens, nombre et taille des fichiers."""
    total = 0
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        entries = zf.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise ValueError("archive trop volumineuse (nombre de fichiers)")
        for info in entries:
            target = (dest / info.filename).resolve()
            if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
                raise ValueError(f"chemin interdit dans l'archive : {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                continue  # liens symboliques ignorés
            total += info.file_size
            if total > MAX_UNZIPPED_BYTES:
                raise ValueError("archive trop volumineuse une fois décompressée")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)


@app.post("/scan/project")
async def api_scan_project(file: UploadFile = File(...), sarif: bool = False,
                           user: dict = Depends(need("developer"))) -> dict:
    """Importer un projet (.zip) et l'analyser entièrement (SBOM + vulnérabilités)."""
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("archive trop volumineuse")
    g = gov()
    with tempfile.TemporaryDirectory(prefix="agentguard-upload-") as tmp:
        root = Path(tmp) / "project"
        root.mkdir()
        try:
            _safe_extract(data, root)
        except zipfile.BadZipFile as e:
            raise ValueError("fichier .zip invalide") from e
        # analyse dans un thread : le serveur reste disponible pendant ce temps
        result = await run_in_threadpool(lambda: g.annotate(scan_project(str(root), policy=g.policy)))
    result["project"] = file.filename
    g.record_scan(user["username"], result)
    if sarif:
        result["sarif"] = to_sarif(result)
    return result


@app.get("/requests")
def list_requests(status: Optional[str] = "pending", user: dict = Depends(need("developer"))) -> list:
    return gov().list_requests(status)


@app.post("/requests/{request_id}/approve")
def approve(request_id: int, body: DecisionIn, user: dict = Depends(need("developer"))) -> dict:
    return gov().decide(request_id, user["username"], True, body.justification, body.totp)


@app.post("/requests/{request_id}/reject")
def reject(request_id: int, body: DecisionIn, user: dict = Depends(need("developer"))) -> dict:
    return gov().decide(request_id, user["username"], False, body.justification, body.totp)


@app.get("/policy")
def policy(user: dict = Depends(need("viewer"))) -> dict:
    return {"policy": gov().policy, "rules": gov().list_rules(), "roles": ROLE_LABELS}


@app.post("/policy/rules")
def add_rule(body: RuleIn, user: dict = Depends(need("security_officer"))) -> dict:
    rid = gov().add_rule(body.kind, body.ecosystem, body.name, body.version, body.reason, actor=user["username"])
    return {"id": rid}


@app.delete("/policy/rules/{rule_id}")
def remove_rule(rule_id: int, user: dict = Depends(need("security_officer"))) -> dict:
    gov().remove_rule(rule_id, actor=user["username"])
    return {"ok": True}


@app.get("/audit")
def audit(limit: int = 200, user: dict = Depends(need("security_officer"))) -> list:
    return gov().audit_log(min(limit, 1000))


@app.get("/audit/verify")
def audit_verify(user: dict = Depends(need("security_officer"))) -> dict:
    return gov().verify_audit()
