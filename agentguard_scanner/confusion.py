"""Détection des attaques par *dependency confusion* (substitution).

Principe de l'attaque (Alex Birsan, 2021) : une entreprise utilise un paquet
interne ``acme-billing`` hébergé sur son dépôt privé. Un attaquant publie
``acme-billing`` en version 99.0 sur le dépôt PUBLIC. Si le gestionnaire de
paquets consulte les deux dépôts, il prend la version la plus haute... donc
celle de l'attaquant.

Trois familles de contrôles :

1. **Configuration dangereuse** : ``pip --extra-index-url`` (CVE-2018-20225,
   jugé « comportement normal » par pip), ``PIP_EXTRA_INDEX_URL``, ``pip.conf``,
   ``.npmrc`` sans liaison ``@scope:registry=`` pour un scope privé.
2. **Nom interne exposé** : un paquet déclaré interne (politique de l'entreprise)
   existe aussi sur le dépôt public -> substitution possible ou déjà en cours.
3. **Nom interne non réservé** : un paquet déclaré dans le projet n'existe pas
   sur le dépôt public -> n'importe qui peut le réserver demain.
"""

from __future__ import annotations

import configparser
import fnmatch
import re
import shlex
from pathlib import Path
from typing import Optional

from .parser import NPM, PYPI, PackageRef

PUBLIC_PYPI = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")
PUBLIC_NPM = ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com")


def _finding(type_: str, severity: str, summary: str, **extra) -> dict:
    return {
        "id": f"AG-{type_.upper()}",
        "cve": extra.pop("cve", None),
        "aliases": [],
        "type": type_,
        "severity": severity,
        "cvss": None,
        "summary": summary,
        "fixed_in": [],
        "source": "agentguard",
        "url": extra.pop("url", None),
        **extra,
    }


def _is_public(url: str, ecosystem: str) -> bool:
    hosts = PUBLIC_PYPI if ecosystem == PYPI else PUBLIC_NPM
    return any(h in url for h in hosts)


# ------------------------------------------------- 1. configuration (commande)

def check_command(command: str) -> list[dict]:
    """Repère les options d'installation qui ouvrent la porte à la confusion."""
    findings = []
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    extra_urls = []
    for i, tok in enumerate(tokens):
        if tok == "--extra-index-url" and i + 1 < len(tokens):
            extra_urls.append(tokens[i + 1])
        elif tok.startswith("--extra-index-url="):
            extra_urls.append(tok.split("=", 1)[1])
        elif tok.startswith("PIP_EXTRA_INDEX_URL="):
            extra_urls.append(tok.split("=", 1)[1])
    for url in extra_urls:
        findings.append(_finding(
            "dependency_confusion_config", "HIGH",
            f"--extra-index-url {url} : pip mélange ce dépôt et PyPI public et prend la version la plus "
            "haute ; un attaquant peut publier un paquet du même nom sur PyPI. Utiliser --index-url seul.",
            cve="CVE-2018-20225", url="https://nvd.nist.gov/vuln/detail/CVE-2018-20225",
        ))
    return findings


# ----------------------------------------------- 1. configuration (projet)

def check_project_config(root: Path) -> list[dict]:
    """Analyse pip.conf / requirements*.txt / .npmrc / package.json du projet."""
    findings: list[dict] = []

    # pip : requirements et fichiers de configuration versionnés avec le projet
    for f in list(root.glob("requirements*.txt")) + list(root.glob("constraints*.txt")):
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if line.strip().startswith("--extra-index-url"):
                findings.append(_finding(
                    "dependency_confusion_config", "HIGH",
                    f"{f.name}:{n} utilise --extra-index-url (CVE-2018-20225) : remplacer par --index-url "
                    "vers un dépôt unique qui fait proxy de PyPI.",
                    cve="CVE-2018-20225", file=f"{f.name}:{n}",
                ))
    for name in ("pip.conf", "pip.ini"):
        f = root / name
        if f.exists():
            cp = configparser.ConfigParser()
            try:
                cp.read_string(f.read_text(encoding="utf-8", errors="ignore"))
                if cp.has_option("global", "extra-index-url") or cp.has_option("install", "extra-index-url"):
                    findings.append(_finding(
                        "dependency_confusion_config", "HIGH",
                        f"{name} déclare extra-index-url : risque de substitution par un paquet public.",
                        cve="CVE-2018-20225", file=name,
                    ))
            except configparser.Error:
                pass

    # npm : un scope privé utilisé sans être lié à son registre
    npmrc = root / ".npmrc"
    scope_registry: dict[str, str] = {}
    default_registry = None
    if npmrc.exists():
        for line in npmrc.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.match(r"\s*(@[\w.-]+):registry\s*=\s*(\S+)", line)
            if m:
                scope_registry[m.group(1)] = m.group(2)
            m = re.match(r"\s*registry\s*=\s*(\S+)", line)
            if m:
                default_registry = m.group(1)
    pkg_json = root / "package.json"
    if pkg_json.exists() and default_registry and not _is_public(default_registry, NPM):
        import json
        try:
            deps = {}
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps.update(data.get(section) or {})
            for dep in deps:
                if not dep.startswith("@"):
                    findings.append(_finding(
                        "dependency_confusion_config", "MEDIUM",
                        f"« {dep} » n'a pas de scope alors qu'un registre privé ({default_registry}) est configuré : "
                        "s'il est interne, le placer sous un scope réservé (@entreprise/...) lié à ce registre.",
                        file="package.json", package=dep,
                    ))
        except ValueError:
            pass
    return findings


# --------------------------------------------- 2. et 3. noms de paquets

def is_internal(ref: PackageRef, policy: Optional[dict]) -> bool:
    if not policy:
        return False
    if ref.ecosystem == NPM:
        for scope in policy.get("internal_scopes", []):
            if ref.name.startswith(scope.rstrip("/") + "/"):
                return True
    return any(fnmatch.fnmatch(ref.name.lower(), pat.lower()) for pat in policy.get("internal_packages", []))


def check_package(ref: PackageRef, exists_publicly: Optional[bool], policy: Optional[dict],
                  declared_in_project: bool = False) -> list[dict]:
    """Contrôles de confusion sur un paquet (appelé avec le résultat du registre public)."""
    findings = []
    if is_internal(ref, policy):
        if exists_publicly:
            findings.append(_finding(
                "dependency_confusion", "CRITICAL",
                f"« {ref.name} » est un paquet INTERNE mais un paquet du même nom existe sur le dépôt public "
                f"{ref.ecosystem} : risque de substitution (dependency confusion).",
            ))
        else:
            findings.append(_finding(
                "internal_name_unclaimed", "LOW",
                f"« {ref.name} » est interne et le nom est libre sur {ref.ecosystem} public : "
                "le réserver (paquet vide) ou utiliser un scope pour empêcher une future substitution.",
            ))
    elif declared_in_project and exists_publicly is False:
        findings.append(_finding(
            "unclaimed_dependency", "MEDIUM",
            f"« {ref.name} » est déclaré dans le projet mais introuvable sur {ref.ecosystem} public : "
            "si c'est un paquet interne, son nom peut être réservé par un attaquant (dependency confusion) ; "
            "sinon c'est peut-être un nom inventé.",
        ))
    return findings
