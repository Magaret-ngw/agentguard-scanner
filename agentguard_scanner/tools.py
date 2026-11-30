"""Moteur Trivy (vulnérabilités) + Syft (SBOM).

Rôle de chaque outil :

* **Syft** produit le SBOM CycloneDX = la liste des ingrédients du logiciel
  (nom, version, purl, fichier d'origine), dépendances transitives comprises
  quand un lockfile est présent.
* **Trivy** confronte ce SBOM (ou le dossier) à sa base de vulnérabilités
  (NVD, GitHub Advisories, PyPA, avis des distributions...).

Limite connue de Trivy, corrigée par AgentGuard : les avis « malware » de
GitHub ne sont pas exposés par défaut dans l'API qu'utilise Trivy, il rate
donc des paquets compromis sans CVE (cas Shai-Hulud, 2025). AgentGuard
complète systématiquement avec OSV.dev (voir ``sources.py``).

Les deux outils sont optionnels : s'ils manquent, le scanner bascule sur OSV
et le signale dans ``engine`` / ``errors`` au lieu de planter.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .parser import NPM, PYPI, PackageRef

_TRIVY_TYPE_TO_ECOSYSTEM = {
    "pip": PYPI, "pipenv": PYPI, "poetry": PYPI, "python-pkg": PYPI, "uv": PYPI, "conda-pkg": PYPI,
    "npm": NPM, "yarn": NPM, "pnpm": NPM, "node-pkg": NPM, "bun": NPM,
}

# Adresse d'un serveur Trivy (mode client/serveur) : la base reste chargée en
# mémoire côté serveur, ce qui ramène une analyse à quelques centaines de ms.
TRIVY_SERVER = os.environ.get("AGENTGUARD_TRIVY_SERVER")          # ex. http://trivy:4954
TRIVY_CACHE_DIR = os.environ.get("AGENTGUARD_TRIVY_CACHE")        # ex. /var/cache/trivy
def _find_bin(name: str) -> str:
    """Chemin de l'outil : variable d'environnement, PATH, puis dossiers
    d'installation des scripts AgentGuard (utile sous Windows quand le PATH
    du terminal n'a pas encore été rafraîchi)."""
    env = os.environ.get(f"AGENTGUARD_{name.upper()}_BIN")
    if env:
        return env
    found = shutil.which(name)
    if found:
        return found
    candidates = []
    if os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "agentguard" / "bin")
    candidates.append(Path.home() / ".local" / "bin")
    for folder in candidates:
        for cand in (folder / f"{name}.exe", folder / name):
            if cand.is_file():
                return str(cand)
    return name


TRIVY_BIN = _find_bin("trivy")
SYFT_BIN = _find_bin("syft")


class ToolError(Exception):
    pass


def available(tool: str) -> bool:
    binary = {"trivy": TRIVY_BIN, "syft": SYFT_BIN}.get(tool, tool)
    return shutil.which(binary) is not None


def _run(cmd: list[str], timeout: float) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{Path(cmd[0]).name} : délai dépassé ({timeout:.1f}s)") from e
    except FileNotFoundError as e:
        raise ToolError(f"{Path(cmd[0]).name} n'est pas installé") from e
    if proc.returncode != 0:
        raise ToolError(f"{Path(cmd[0]).name} a échoué (code {proc.returncode}) : {proc.stderr.strip()[:300]}")
    return proc.stdout


def tool_versions() -> dict:
    """Versions des outils, pour la traçabilité du rapport."""
    out = {}
    for name, cmd in (("trivy", [TRIVY_BIN, "--version", "--format", "json"]), ("syft", [SYFT_BIN, "version", "-o", "json"])):
        if not available(name):
            out[name] = None
            continue
        try:
            data = json.loads(_run(cmd, 10))
            out[name] = data.get("Version") or data.get("version")
        except (ToolError, ValueError):
            out[name] = "inconnue"
    return out


# ------------------------------------------------------------------- Syft

def syft_sbom(path: str, timeout: float = 120) -> dict:
    """SBOM CycloneDX (JSON) du dossier ``path``."""
    out = _run([SYFT_BIN, "scan", f"dir:{path}", "-o", "cyclonedx-json", "-q"], timeout)
    return json.loads(out)


def _purl_ecosystem(purl: str) -> Optional[str]:
    if purl.startswith("pkg:pypi/"):
        return PYPI
    if purl.startswith("pkg:npm/"):
        return NPM
    return None


def sbom_components(sbom: dict) -> list[dict]:
    """Liste simplifiée des composants d'un SBOM CycloneDX."""
    comps = []
    for c in sbom.get("components") or []:
        purl = c.get("purl") or ""
        props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
        name = c.get("name")
        group = c.get("group")
        if group and purl.startswith("pkg:npm/"):
            name = f"{group}/{name}" if not name.startswith("@") else name
        comps.append({
            "name": name,
            "version": c.get("version"),
            "ecosystem": _purl_ecosystem(purl),
            "purl": purl,
            "found_in": props.get("syft:location:0:path"),
            "found_by": props.get("syft:package:foundBy"),
        })
    return comps


# ------------------------------------------------------------------ Trivy

def _trivy_base(subcommand: str) -> list[str]:
    cmd = [TRIVY_BIN, subcommand, "--scanners", "vuln", "--format", "json", "--quiet"]
    if TRIVY_SERVER:
        cmd += ["--server", TRIVY_SERVER]
    else:
        # la base est mise à jour par un job séparé (CronJob / docker compose),
        # jamais pendant une analyse : plus rapide et reproductible
        if os.environ.get("AGENTGUARD_TRIVY_UPDATE_DB") != "1":
            cmd += ["--skip-db-update"]
        if TRIVY_CACHE_DIR:
            cmd += ["--cache-dir", TRIVY_CACHE_DIR]
    return cmd


def trivy_fs(path: str, timeout: float = 120) -> dict:
    return json.loads(_run(_trivy_base("fs") + [path], timeout))


def trivy_sbom(sbom_path: str, timeout: float = 120) -> dict:
    return json.loads(_run(_trivy_base("sbom") + [sbom_path], timeout))


def _cvss_from_trivy(v: dict) -> Optional[float]:
    cvss = v.get("CVSS") or {}
    for src in ("ghsa", "nvd", "redhat"):
        score = (cvss.get(src) or {}).get("V3Score")
        if score is not None:
            return float(score)
    return None


def parse_trivy_report(report: dict) -> list[dict]:
    """Rapport JSON Trivy -> liste de paquets au format commun."""
    by_pkg: dict[tuple, dict] = {}
    for result in report.get("Results") or []:
        eco = _TRIVY_TYPE_TO_ECOSYSTEM.get(result.get("Type", ""), result.get("Type"))
        for v in result.get("Vulnerabilities") or []:
            key = (eco, (v.get("PkgName") or "").lower(), v.get("InstalledVersion"))
            entry = by_pkg.setdefault(key, {
                "package": v.get("PkgName"),
                "version": v.get("InstalledVersion"),
                "ecosystem": eco,
                "target": result.get("Target"),
                "vulns": [],
            })
            vid = v.get("VulnerabilityID", "?")
            cwes = v.get("CweIDs") or []
            malware = "CWE-506" in cwes
            refs = [r for r in v.get("References") or [] if "GHSA-" in r]
            aliases = sorted({r.rsplit("/", 1)[-1] for r in refs if r.rsplit("/", 1)[-1].startswith("GHSA-")} - {vid})
            entry["vulns"].append({
                "id": vid,
                "cve": vid if vid.startswith("CVE-") else None,
                "aliases": aliases,
                "type": "malware" if malware else "vulnerability",
                "severity": "CRITICAL" if malware else (v.get("Severity") or "UNKNOWN").upper(),
                "cvss": _cvss_from_trivy(v),
                "summary": (v.get("Title") or v.get("Description") or "")[:200],
                "fixed_in": [x.strip() for x in (v.get("FixedVersion") or "").split(",") if x.strip()],
                "source": "trivy",
                "detected_by": ["trivy"],
                "url": v.get("PrimaryURL"),
            })
    return list(by_pkg.values())


# ------------------------------------- mode commande : projet « fantôme »

def materialize(refs: Iterable[PackageRef], resolved: dict[tuple, str], dest: str) -> list[str]:
    """Écrit dans ``dest`` un mini-projet contenant uniquement les paquets à
    installer (versions exactes), pour que Syft et Trivy puissent l'analyser
    AVANT l'installation réelle. Retourne la liste des fichiers créés.
    """
    py, js = [], {}
    for r in refs:
        version = r.version or resolved.get((r.ecosystem, r.name.lower()))
        if not version:
            continue
        if r.ecosystem == PYPI:
            py.append(f"{r.name}=={version}")
        elif r.ecosystem == NPM:
            js[r.name] = version
    files = []
    root = Path(dest)
    if py:
        (root / "requirements.txt").write_text("\n".join(py) + "\n", encoding="utf-8")
        files.append("requirements.txt")
    if js:
        (root / "package.json").write_text(json.dumps({"name": "agentguard-probe", "version": "0.0.0", "dependencies": js}), encoding="utf-8")
        lock = {
            "name": "agentguard-probe", "version": "0.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": "agentguard-probe", "version": "0.0.0", "dependencies": js},
                         **{f"node_modules/{n}": {"version": v} for n, v in js.items()}},
        }
        (root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        files += ["package.json", "package-lock.json"]
    return files


@dataclass
class ToolRun:
    packages: list[dict]
    sbom: Optional[dict]
    errors: list[str]
    engine: str


def scan_with_tools(path: str, timeout: float, want_sbom: bool = True, sbom_first: bool = True) -> ToolRun:
    """Pipeline Syft -> Trivy sur un dossier.

    ``sbom_first`` : Trivy analyse le SBOM produit par Syft (le SBOM devient la
    source de vérité, même inventaire pour l'audit et pour les failles).
    Sinon Trivy analyse le dossier directement (plus rapide pour une commande).
    """
    errors: list[str] = []
    sbom = None
    packages: list[dict] = []
    has_syft, has_trivy = available("syft"), available("trivy")
    if not has_syft:
        errors.append("syft n'est pas installé : pas de SBOM CycloneDX")
    if not has_trivy:
        errors.append("trivy n'est pas installé : CVE via OSV uniquement")

    engine_parts = []
    report = None
    if sbom_first:
        # projet : Syft d'abord, puis Trivy analyse le SBOM (même inventaire partout)
        if want_sbom and has_syft:
            try:
                sbom = syft_sbom(path, timeout=timeout)
            except (ToolError, ValueError) as e:
                errors.append(str(e))
        if has_trivy:
            try:
                if sbom is not None:
                    with tempfile.NamedTemporaryFile("w", suffix=".cdx.json", delete=False) as fh:
                        json.dump(sbom, fh)
                        sbom_file = fh.name
                    try:
                        report = trivy_sbom(sbom_file, timeout=timeout)
                    finally:
                        os.unlink(sbom_file)
                else:
                    report = trivy_fs(path, timeout=timeout)
            except (ToolError, ValueError) as e:
                errors.append(str(e))
    else:
        # commande : Syft et Trivy en parallèle pour tenir le budget de 2 s
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_sbom = pool.submit(syft_sbom, path, timeout) if (want_sbom and has_syft) else None
            f_trivy = pool.submit(trivy_fs, path, timeout) if has_trivy else None
            for fut, label in ((f_sbom, "sbom"), (f_trivy, "trivy")):
                if fut is None:
                    continue
                try:
                    if label == "sbom":
                        sbom = fut.result()
                    else:
                        report = fut.result()
                except (ToolError, ValueError) as e:
                    errors.append(str(e))
    if sbom is not None:
        engine_parts.append("syft")
    if report is not None:
        packages = parse_trivy_report(report)
        engine_parts.append("trivy")
    return ToolRun(packages=packages, sbom=sbom, errors=errors, engine="+".join(engine_parts))
