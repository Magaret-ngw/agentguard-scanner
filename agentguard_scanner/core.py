"""Cœur du moteur d'analyse AgentGuard (partie Magaret).

Points d'entrée :

* ``scan_command("pip install reqeusts")`` : contrôle AVANT installation, appelé
  par le hook de l'agent IA (Axel). Budget : moins de 2 s.
* ``scan_project("/chemin/projet")`` : analyse complète d'un projet (interface
  Streamlit, CI/CD, API). Pipeline : Syft (SBOM) -> Trivy (CVE) -> OSV (malwares)
  -> contrôles AgentGuard (typosquatting, slopsquatting, dependency confusion,
  réputation, imports non déclarés).

Chaque paquet produit un objet au format JSON commun (voir ``schema/``) ::

    {"package": "reqeusts", "ecosystem": "PyPI", "version": null, "vulns": [...]}

Donia ajoute ``score`` et ``level``, Axel ajoute ``decision``.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import confusion, sources, tools, typosquat
from .imports import scan_imports
from .parser import NPM, PYPI, PackageRef, parse_install_command

SCANNER_VERSION = "0.3.0"
DEFAULT_BUDGET_S = 1.8          # marge sous les 2 s demandés
NEW_PACKAGE_DAYS = 30
CACHE_TTL_S = 3600
CACHE_DIR = Path(os.environ.get("AGENTGUARD_CACHE", Path(tempfile.gettempdir()) / "agentguard-cache"))
OFFLINE = os.environ.get("AGENTGUARD_OFFLINE") == "1"
MAX_REGISTRY_CHECKS = int(os.environ.get("AGENTGUARD_MAX_REGISTRY_CHECKS", "150"))
MAX_TRANSITIVE_REPUTATION = 60  # vérifications de réputation pour les transitives au nom suspect
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


# ----------------------------------------------------------------- cache

def _cache_key(ref: PackageRef) -> Path:
    h = hashlib.sha256(f"{SCANNER_VERSION}|{ref.ecosystem}|{ref.name.lower()}|{ref.version}".encode()).hexdigest()[:24]
    return CACHE_DIR / f"{h}.json"


def _cache_get(ref: PackageRef) -> Optional[dict]:
    p = _cache_key(ref)
    try:
        if time.time() - p.stat().st_mtime < CACHE_TTL_S:
            return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return None


def _cache_put(ref: PackageRef, result: dict) -> None:
    if result.get("errors"):
        return  # on ne met pas en cache un scan incomplet
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _cache_key(ref).write_text(json.dumps(result), encoding="utf-8")
    except OSError:
        pass


def _finding(type_: str, severity: str, summary: str, id_: Optional[str] = None, **extra) -> dict:
    return {
        "id": id_ or f"AG-{type_.upper()}",
        "cve": None,
        "aliases": [],
        "type": type_,
        "severity": severity,
        "cvss": None,
        "summary": summary,
        "fixed_in": [],
        "source": "agentguard",
        "url": None,
        **extra,
    }


def max_severity(vulns: list[dict]) -> Optional[str]:
    for s in SEVERITIES:
        if any(v["severity"] == s for v in vulns):
            return s
    return None


# ------------------------------------------------- un paquet (registre + OSV)

def _registry_findings(ref: PackageRef, registry: sources.RegistryInfo, origin: str) -> list[dict]:
    out = []
    if not registry.exists:
        if origin == "import":
            out.append(_finding(
                "unknown_package", "LOW",
                f"L'import « {ref.name} » ne correspond à aucun paquet {ref.ecosystem} du même nom "
                "(module interne ou nom d'import différent du nom du paquet) : à vérifier avant d'installer.",
            ))
        else:
            out.append(_finding(
                "unknown_package", "HIGH",
                f"« {ref.name} » n'existe pas sur {ref.ecosystem} : nom halluciné ou paquet supprimé "
                "(risque de slopsquatting : un attaquant peut réserver ce nom).",
            ))
        return out
    if ref.version and registry.version_exists is False:
        out.append(_finding("unknown_version", "MEDIUM",
                            f"La version {ref.version} n'existe pas (dernière : {registry.latest_version})"))
    if registry.created:
        age_days = (datetime.now(timezone.utc) - registry.created).days
        if age_days < NEW_PACKAGE_DAYS:
            out.append(_finding("new_package", "MEDIUM",
                                f"Paquet publié il y a seulement {age_days} jour(s) ({registry.release_count} version(s))",
                                age_days=age_days))
    if registry.has_install_scripts:
        out.append(_finding("install_script", "LOW",
                            "Le paquet exécute un script à l'installation : "
                            + ", ".join(registry.extra.get("install_scripts", {}).keys()),
                            scripts=registry.extra.get("install_scripts")))
    return out


ESTABLISHED_DAYS = 365
ESTABLISHED_RELEASES = 5


def _weigh_typosquat_with_reputation(vulns: list[dict], registry: sources.RegistryInfo) -> None:
    """Un nom proche d'un paquet populaire n'est suspect que si le paquet est
    récent ou peu publié : ``node-uuid`` (2011, 30 versions) est légitime,
    ``reqeusts`` (inexistant) ou un clone publié la semaine dernière ne le sont pas."""
    if not (registry.exists and registry.created and registry.release_count):
        return
    age = (datetime.now(timezone.utc) - registry.created).days
    if age >= ESTABLISHED_DAYS and registry.release_count >= ESTABLISHED_RELEASES:
        for v in vulns:
            if v["type"] == "typosquat":
                v["severity"] = "LOW"
                v["summary"] += f" ; paquet établi ({age // 365} an(s), {registry.release_count} versions) : probablement légitime"


def typosquat_for_transitive(ref: PackageRef) -> Optional[dict]:
    """Dépendances transitives (sans données de registre) : seules les
    techniques les plus fiables sont retenues, en gravité moyenne."""
    hit = typosquat.check(ref.name, ref.ecosystem)
    if not hit or hit.technique == "préfixe/suffixe" or (hit.technique == "faute de frappe" and hit.distance > 1):
        return None
    return _finding("typosquat", "MEDIUM", f"Nom suspect : ressemble à « {hit.target} » ({hit.technique})",
                    suggestion=hit.target)


def scan_package(ref: PackageRef, budget_s: float = DEFAULT_BUDGET_S, use_cache: bool = True,
                 origin: str = "command") -> dict:
    """Analyse un paquet : typosquatting + registre public + OSV.

    Ne lève jamais d'exception : les problèmes vont dans ``errors``.
    """
    t0 = time.monotonic()
    if use_cache and not OFFLINE:
        cached = _cache_get(ref)
        if cached and cached.get("origin") == origin:
            cached["cached"] = True
            cached["scan_ms"] = int((time.monotonic() - t0) * 1000)
            return cached

    vulns: list[dict] = []
    errors: list[str] = []
    checks = {"typosquat": False, "registry": False, "osv": False, "trivy": False}
    resolved_version = ref.version
    registry: Optional[sources.RegistryInfo] = None

    hit = typosquat.check(ref.name, ref.ecosystem)
    checks["typosquat"] = True
    if hit:
        vulns.append(_finding(
            "typosquat", "HIGH",
            f"Nom suspect : ressemble à « {hit.target} » ({hit.technique}"
            + (f", {hit.distance} caractère(s) d'écart" if hit.distance else "") + ")",
            suggestion=hit.target,
        ))

    osv_results: list[dict] = []
    if not OFFLINE:
        deadline = t0 + budget_s
        pool = ThreadPoolExecutor(max_workers=5)

        def osv_for(version: Optional[str], timeout: float) -> tuple:
            """Requête détaillée + requête « identifiants seuls » en parallèle."""
            return (pool.submit(sources.query_osv, ref, version, timeout),
                    pool.submit(sources.query_osv_ids, ref, version, timeout))

        def collect(futs: tuple, version: Optional[str], label: str) -> Optional[list]:
            full, ids = futs
            if full.done() and full.exception() is None:
                checks["osv"] = True
                return full.result()
            if ids.done() and ids.exception() is None:
                checks["osv"] = True
                errors.append(f"osv{label} : détails en retard, alertes minimales à partir des identifiants")
                return sources.findings_from_ids(ids.result(), version)
            err = full.exception() if full.done() else None
            errors.append(f"osv{label} : {err or 'délai dépassé'}")
            return None

        try:
            f_reg = pool.submit(sources.fetch_registry, ref, budget_s)
            f_osv = osv_for(ref.version, budget_s)
            wait([f_reg, f_osv[0]], timeout=max(0.05, deadline - time.monotonic()))
            if not f_osv[0].done():  # laisser une chance à la requête légère
                wait([f_osv[1]], timeout=max(0.0, deadline - time.monotonic()))
            if f_reg.done():
                try:
                    registry = f_reg.result()
                    checks["registry"] = True
                except sources.SourceError as e:
                    errors.append(f"registre : {e}")
            else:
                errors.append("registre : délai dépassé")
            first = collect(f_osv, ref.version, "")
            if first is not None:
                osv_results.extend(first)

            # sans version : on analyse la version que pip/npm installerait (la dernière)
            if not ref.version and registry and registry.latest_version:
                resolved_version = registry.latest_version
                remaining = deadline - time.monotonic()
                if remaining > 0.1:
                    f2 = osv_for(resolved_version, remaining)
                    wait([f2[0]], timeout=remaining)
                    if not f2[0].done():
                        wait([f2[1]], timeout=max(0.0, deadline - time.monotonic()))
                    second = collect(f2, resolved_version, f" ({resolved_version})")
                    if second is not None:
                        # la version installée est connue : on remplace les résultats « sans
                        # version » (malwares de TOUTES les versions, ex. axios 1.14.1)
                        osv_results = list(second)
                else:
                    errors.append(f"osv ({resolved_version}) : délai dépassé")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        vulns.extend(sources.dedupe(osv_results))
        if registry is not None:
            vulns.extend(_registry_findings(ref, registry, origin))
            _weigh_typosquat_with_reputation(vulns, registry)

    result = {
        "package": ref.name,
        "ecosystem": ref.ecosystem,
        "version": ref.version,
        "resolved_version": resolved_version,
        "origin": origin,
        "vulns": vulns,
        "registry": registry.to_dict() if registry else None,
        "checks": checks,
        "errors": errors,
        "cached": False,
        "scan_ms": int((time.monotonic() - t0) * 1000),
        "scanner": SCANNER_VERSION,
    }
    if use_cache and not OFFLINE:
        _cache_put(ref, result)
    return result


def _merge_tool_results(packages: list[dict], tool_pkgs: list[dict]) -> list[dict]:
    """Ajoute les vulnérabilités trouvées par Trivy aux paquets correspondants."""
    index = {}
    for p in packages:
        index.setdefault((p["ecosystem"], p["package"].lower()), []).append(p)
    extra = []
    for tp in tool_pkgs:
        candidates = index.get((tp["ecosystem"], (tp["package"] or "").lower()), [])
        target = next((c for c in candidates if (c.get("resolved_version") or c.get("version")) == tp["version"]),
                      candidates[0] if candidates else None)
        if target is None:
            extra.append({**tp, "origin": "trivy", "resolved_version": tp["version"], "registry": None,
                          "checks": {"trivy": True}, "errors": []})
            continue
        target["vulns"] = sources.dedupe(
            [v for v in target["vulns"] if v["source"] != "agentguard"] + tp["vulns"]
        ) + [v for v in target["vulns"] if v["source"] == "agentguard"]
        target.setdefault("checks", {})["trivy"] = True
    return packages + extra


def _apply_confusion(pkg: dict, policy: Optional[dict], declared: bool) -> None:
    reg = pkg.get("registry")
    exists = reg.get("exists") if reg else None
    ref = PackageRef(pkg["package"], pkg.get("version"), pkg["ecosystem"])
    found = confusion.check_package(ref, exists, policy, declared_in_project=declared)
    if found:
        # un paquet interne absent du public n'est ni halluciné ni « inconnu »
        if confusion.is_internal(ref, policy) or declared:
            pkg["vulns"] = [v for v in pkg["vulns"] if v["type"] != "unknown_package"]
        pkg["vulns"].extend(found)


# --------------------------------------------------------- mode « commande »

def scan_command(command: str, cwd: Optional[str] = None, budget_s: float = DEFAULT_BUDGET_S,
                 policy: Optional[dict] = None, use_tools: bool = True) -> dict:
    """Point d'entrée du hook : analyse tous les paquets d'une commande shell
    AVANT qu'elle ne s'exécute, en moins de ``budget_s`` secondes.

    * Versions toutes précisées (``jinja2==2.10``) : Trivy démarre EN MÊME
      TEMPS que les requêtes OSV et registres (gain : la durée de Trivy ne
      s'ajoute plus à celle d'OSV).
    * Version non précisée : il faut d'abord connaître la version qui sera
      installée (registre), puis Trivy reçoit le temps restant.
    * Syft ne retarde jamais le verdict : son SBOM est joint s'il est prêt à
      temps, sinon le résultat part sans lui (la détection n'en dépend pas).
    """
    t0 = time.monotonic()
    deadline = t0 + budget_s
    refs = parse_install_command(command, cwd=cwd)
    cmd_findings = confusion.check_command(command)
    packages: list[dict] = []
    errors: list[str] = []
    engine: list[str] = []
    sbom_components = None

    if refs:
        tools_on = use_tools and not OFFLINE and tools.available("trivy")
        syft_on = tools_on and tools.available("syft")
        all_pinned = all(r.version for r in refs)
        pool = ThreadPoolExecutor(max_workers=min(8, len(refs)) + 2)
        tmp = tempfile.mkdtemp(prefix="agentguard-")
        trivy_fut = syft_fut = None

        def start_tools(resolved: dict, timeout: float) -> None:
            nonlocal trivy_fut, syft_fut
            if timeout > 0.2 and tools.materialize(refs, resolved, tmp):
                trivy_fut = pool.submit(tools.trivy_fs, tmp, timeout)
                if syft_on:
                    syft_fut = pool.submit(tools.syft_sbom, tmp, timeout)

        try:
            if tools_on and all_pinned:
                start_tools({}, budget_s)
            pkg_budget = budget_s if (all_pinned or not tools_on) else budget_s * 0.55
            futures = [pool.submit(scan_package, r, pkg_budget) for r in refs]
            packages = [f.result() for f in futures]  # chacun respecte son propre budget

            if tools_on and not all_pinned:
                resolved = {(p["ecosystem"], p["package"].lower()): p["resolved_version"] for p in packages}
                start_tools(resolved, deadline - time.monotonic())

            if trivy_fut is not None:
                done, _ = wait([trivy_fut], timeout=max(0.0, deadline - time.monotonic()))
                if done:
                    try:
                        packages = _merge_tool_results(packages, tools.parse_trivy_report(trivy_fut.result()))
                        engine.append("trivy")
                    except (tools.ToolError, ValueError) as e:
                        errors.append(str(e))
                else:
                    errors.append("trivy : délai dépassé, vulnérabilités issues d'OSV.dev")
            elif tools_on:
                errors.append("trivy : plus assez de temps dans le budget, vulnérabilités issues d'OSV.dev")
            if syft_fut is not None:
                # court délai de grâce (Syft finit souvent juste après Trivy), jamais au-delà du budget
                wait([syft_fut], timeout=max(0.0, min(0.25, deadline - time.monotonic())))
                if syft_fut.done() and syft_fut.exception() is None:
                    sbom_components = tools.sbom_components(syft_fut.result())
                    engine.insert(0, "syft")
                else:
                    errors.append("syft : SBOM non terminé dans le délai (le verdict n'en dépend pas)")
            if use_tools and not tools.available("trivy"):
                errors.append("trivy indisponible : vulnérabilités via OSV.dev uniquement")
        finally:
            pending = [f for f in (trivy_fut, syft_fut) if f is not None and not f.done()]
            pool.shutdown(wait=False, cancel_futures=True)
            if pending:  # nettoyage quand les outils encore en cours auront fini
                threading.Thread(target=lambda: (wait(pending), shutil.rmtree(tmp, ignore_errors=True)),
                                 daemon=True).start()
            else:
                shutil.rmtree(tmp, ignore_errors=True)

        engine.append("osv")
        for p in packages:
            _apply_confusion(p, policy, declared=False)
            for f in cmd_findings:
                p["vulns"].append(dict(f))

    return {
        "command": command,
        "is_install": bool(refs),
        "engine": "+".join(dict.fromkeys(engine)) or "aucun",
        "packages": packages,
        "command_findings": cmd_findings,
        "sbom_components": sbom_components,
        "errors": errors,
        "scan_ms": int((time.monotonic() - t0) * 1000),
        "scanner": SCANNER_VERSION,
    }


# ----------------------------------------------------------- mode « projet »

def _refs_from_manifests(root: Path) -> list[PackageRef]:
    """Dépendances DIRECTES déclarées : requirements*.txt, pyproject.toml, package.json."""
    refs: list[PackageRef] = []
    for req in root.glob("requirements*.txt"):
        refs.extend(parse_install_command(f"pip install -r {req.name}", cwd=str(root)))
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        try:
            import tomllib
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            deps = list((data.get("project") or {}).get("dependencies") or [])
            poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
            deps += [f"{k}=={v}" if isinstance(v, str) and v[:1].isdigit() else k for k, v in poetry.items() if k != "python"]
            from .parser import parse_pip_spec
            refs.extend(r for r in (parse_pip_spec(d) for d in deps) if r)
        except (ValueError, OSError, ImportError):
            pass
    pkg_json = root / "package.json"
    if pkg_json.exists():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            locked = _npm_lock_direct_versions(root)
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, spec in (data.get(section) or {}).items():
                    version = locked.get(name)
                    if not version and isinstance(spec, str):
                        cleaned = spec.lstrip("^~=v")
                        version = cleaned if cleaned.replace(".", "").isdigit() else None
                    refs.append(PackageRef(name, version, NPM))
        except (OSError, ValueError):
            pass
    return refs


def _load_npm_lock(root: Path) -> dict:
    for name in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            return json.loads((root / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return {}


def _npm_lock_direct_versions(root: Path) -> dict:
    data = _load_npm_lock(root)
    out = {}
    for key, meta in (data.get("packages") or {}).items():          # lockfile v2 / v3
        if key.startswith("node_modules/") and key.count("node_modules/") == 1:
            out[key[len("node_modules/"):]] = meta.get("version")
    if not out:                                                       # lockfile v1
        for name, meta in (data.get("dependencies") or {}).items():
            out[name] = (meta or {}).get("version")
    return out


def _refs_from_lockfiles(root: Path) -> list[tuple[PackageRef, str]]:
    """TOUTES les dépendances figées, transitives comprises, lues directement dans
    les fichiers de verrouillage (complète Syft, ou le remplace s'il est absent)."""
    out: list[tuple[PackageRef, str]] = []
    data = _load_npm_lock(root)
    lock_name = "package-lock.json" if (root / "package-lock.json").exists() else "npm-shrinkwrap.json"
    if data.get("packages"):                                          # v2 / v3
        for key, meta in data["packages"].items():
            if "node_modules/" in key and isinstance(meta, dict) and meta.get("version") and not meta.get("link"):
                out.append((PackageRef(key.rsplit("node_modules/", 1)[1], meta["version"], NPM), lock_name))
    elif data.get("dependencies"):                                    # v1 : arbre récursif
        stack = list(data["dependencies"].items())
        while stack:
            name, meta = stack.pop()
            if isinstance(meta, dict):
                if meta.get("version") and "/" not in meta["version"].split("@")[0][:1]:
                    out.append((PackageRef(name, meta["version"], NPM), lock_name))
                stack.extend((meta.get("dependencies") or {}).items())
    try:
        import tomllib
        for lock in ("poetry.lock", "uv.lock"):
            f = root / lock
            if f.exists():
                for pkg in tomllib.loads(f.read_text(encoding="utf-8")).get("package") or []:
                    if pkg.get("name") and pkg.get("version"):
                        out.append((PackageRef(pkg["name"], pkg["version"], PYPI), lock))
    except (ImportError, ValueError, OSError):
        pass
    pipfile = root / "Pipfile.lock"
    if pipfile.exists():
        try:
            data = json.loads(pipfile.read_text(encoding="utf-8"))
            for section in ("default", "develop"):
                for name, meta in (data.get(section) or {}).items():
                    version = str((meta or {}).get("version", "")).lstrip("=")
                    if version:
                        out.append((PackageRef(name, version, PYPI), "Pipfile.lock"))
        except (OSError, ValueError):
            pass
    return out


def _summary(packages: list[dict], project_findings: list[dict]) -> dict:
    sev = Counter()
    types = Counter()
    at_risk = 0
    for p in packages:
        if p["vulns"]:
            at_risk += 1
        for v in p["vulns"]:
            sev[v["severity"]] += 1
            types[v["type"]] += 1
    for f in project_findings:
        sev[f["severity"]] += 1
        types[f["type"]] += 1
    return {
        "packages": len(packages),
        "packages_at_risk": at_risk,
        "by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "by_type": dict(types.most_common()),
        "max_severity": next((s for s in SEVERITIES if sev.get(s)), None),
    }


def _osv_in_bulk(items: list[dict], errors: list[str]) -> list[list[dict]]:
    """OSV pour un grand nombre de composants : identifiants par lots, puis
    détails des seules failles trouvées (en parallèle, avec cache)."""
    refs = [i["ref"] for i in items]
    try:
        ids = sources.query_osv_batch(refs)
    except sources.SourceError as e:
        errors.append(f"osv (lots) : {e}")
        return [[] for _ in items]
    unique = sorted({vid for lst in ids for vid in lst})
    details: dict[str, dict] = {}

    def fetch(vid: str) -> None:
        try:
            raw = sources.get_osv_vuln(vid)
            if raw:
                details[vid] = sources.normalize_osv_vuln(raw)
        except sources.SourceError:
            pass

    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(fetch, unique))
    out = []
    for item, lst in zip(items, ids):
        vulns = [details[v] for v in lst if v in details]
        vulns += sources.findings_from_ids([v for v in lst if v not in details], item["ref"].version)
        if not item["ref"].version:
            vulns = [v for v in vulns if v["type"] == "malware"]
        out.append(sources.dedupe(vulns))
    return out


def scan_project(path: str, use_tools: bool = True, timeout_s: float = 300, policy: Optional[dict] = None,
                 include_imports: bool = True) -> dict:
    """Analyse complète d'un projet : inventaire (SBOM), vulnérabilités, malwares,
    noms suspects, dependency confusion et dépendances utilisées mais non déclarées."""
    t0 = time.monotonic()
    root = Path(path).resolve()
    errors: list[str] = []

    # 1) Syft -> SBOM, Trivy -> CVE (sur le SBOM)
    run = tools.scan_with_tools(str(root), timeout=timeout_s, want_sbom=True, sbom_first=True) if use_tools \
        else tools.ToolRun([], None, ["outils externes désactivés"], "")
    errors.extend(run.errors)

    # 2) Inventaire : SBOM + fichiers de verrouillage + manifestes + imports du code.
    #    Clé = (écosystème, nom, version) : deux versions d'un même paquet restent distinctes.
    inventory: dict[tuple, dict] = {}
    by_name: dict[tuple, list] = {}

    def add(ref: PackageRef, origin: str, found_in: Optional[str] = None, direct: bool = False,
            from_code: bool = False, imports: Optional[dict] = None) -> None:
        name_key = (ref.ecosystem, ref.name.lower())
        keys = by_name.setdefault(name_key, [])
        if ref.version is None and keys:
            targets = [inventory[k] for k in keys]           # rattaché aux versions connues
        else:
            key = name_key + (ref.version or "",)
            blank = name_key + ("",)
            if key not in inventory:
                if ref.version and blank in inventory:       # la version est enfin connue
                    item = inventory.pop(blank)
                    keys.remove(blank)
                    item["ref"] = ref
                else:
                    item = {"ref": ref, "origin": origin, "direct": False, "declared": not from_code,
                            "found_in": [], "imports": None}
                inventory[key] = item
                keys.append(key)
            targets = [inventory[key]]
        for t in targets:
            if found_in:
                t["found_in"].append(found_in)
            if direct or from_code:
                t["direct"] = True
            if not from_code:
                t["declared"] = True
            if imports:
                t["imports"] = imports

    components = tools.sbom_components(run.sbom) if run.sbom else []
    for c in components:
        if c["ecosystem"] and c["name"]:
            add(PackageRef(c["name"], c["version"], c["ecosystem"]), "sbom", found_in=c.get("found_in"))
    for ref, lock in _refs_from_lockfiles(root):
        add(ref, "lockfile", found_in=lock)
    for ref in _refs_from_manifests(root):
        add(ref, "manifest", direct=True)
    if include_imports:
        for use in scan_imports(str(root)):
            origin = "import" if use.how == "import" and use.guessed else "code"
            add(use.ref, origin, from_code=True, imports=use.to_dict())

    # 3) Enrichissement
    #    - dépendances directes et non déclarées : registre (existence, âge, scripts) + OSV détaillé
    #    - toutes les autres (transitives) : OSV par lots + typosquatting
    items = list(inventory.values())
    priority = [i for i in items if i["direct"] or not i["declared"]]
    selected = priority[:MAX_REGISTRY_CHECKS]
    leftover = priority[MAX_REGISTRY_CHECKS:] + [i for i in items if not (i["direct"] or not i["declared"])]

    def enrich(item: dict) -> dict:
        return scan_package(item["ref"], budget_s=8.0, origin="import" if item["origin"] == "import" else "project")

    with ThreadPoolExecutor(max_workers=8) as pool:
        packages = list(pool.map(enrich, selected))
    bulk = _osv_in_bulk(leftover, errors) if (leftover and not OFFLINE) else [[] for _ in leftover]
    transitive = []
    for item, osv_vulns in zip(leftover, bulk):
        ref = item["ref"]
        squat = typosquat_for_transitive(ref)
        transitive.append({
            "package": ref.name, "ecosystem": ref.ecosystem, "version": ref.version, "resolved_version": ref.version,
            "origin": "project", "registry": None, "errors": [], "checks": {"typosquat": True, "osv": True},
            "vulns": ([squat] if squat else []) + osv_vulns,
        })
    # Les rares noms suspects parmi les transitives passent par la même règle de
    # réputation que les dépendances directes (paquet établi → alerte faible).
    suspects = [t for t in transitive if any(v["type"] == "typosquat" for v in t["vulns"])][:MAX_TRANSITIVE_REPUTATION]
    if suspects and not OFFLINE:
        def reputation(pkg: dict) -> None:
            try:
                info = sources.fetch_registry(PackageRef(pkg["package"], pkg["version"], pkg["ecosystem"]), timeout=6)
            except sources.SourceError as e:
                pkg["errors"].append(f"registre : {e}")
                return
            pkg["registry"] = info.to_dict()
            pkg["checks"]["registry"] = True
            _weigh_typosquat_with_reputation(pkg["vulns"], info)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(reputation, suspects))
    packages.extend(transitive)

    for pkg, item in zip(packages, selected + leftover):
        pkg["direct"] = item["direct"]
        pkg["declared"] = item["declared"]
        pkg["found_in"] = sorted(set(item["found_in"]))
        pkg["imports"] = item["imports"]
        if not item["declared"]:
            locs = ", ".join((item["imports"] or {}).get("locations", [])[:3])
            pkg["vulns"].append(_finding(
                "undeclared_dependency", "LOW",
                f"Utilisé dans le code ({locs}) mais déclaré nulle part (requirements.txt / package.json) : "
                "version non figée, invisible pour Trivy, Dependabot ou npm audit.",
            ))

    packages = _merge_tool_results(packages, run.packages)
    for p in packages:
        _apply_confusion(p, policy, declared=bool(p.get("declared") and p.get("direct")))

    project_findings = confusion.check_project_config(root)
    engine = "+".join(filter(None, [run.engine, "osv", "agentguard"]))
    undeclared = sum(1 for i in items if not i["declared"])
    return {
        "project": str(root),
        "engine": engine,
        "tools": tools.tool_versions() if use_tools else {},
        "sbom": run.sbom,
        "sbom_components": components or None,
        "component_count": len(packages),
        "direct_count": sum(1 for i in items if i["direct"]),
        "undeclared_count": undeclared,
        "packages": packages,
        "project_findings": project_findings,
        "summary": _summary(packages, project_findings),
        "errors": errors,
        "scan_ms": int((time.monotonic() - t0) * 1000),
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanner": SCANNER_VERSION,
    }
