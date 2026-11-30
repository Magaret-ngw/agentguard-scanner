"""Sources de données externes : registres (PyPI / npm) et base OSV.

Uniquement la bibliothèque standard (urllib) pour que le hook reste léger.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from .parser import NPM, PYPI, PackageRef

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
USER_AGENT = "AgentGuard-Scanner/0.1 (projet de fin d'etudes)"


class SourceError(Exception):
    """Erreur réseau / timeout : le scan continue avec ce qu'il a."""


def _http_json(url: str, timeout: float, payload: Optional[dict] = None) -> Any:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise SourceError(f"HTTP {e.code} sur {url}") from e
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise SourceError(f"{type(e).__name__}: {e} ({url})") from e


# ---------------------------------------------------------------- registres

@dataclass
class RegistryInfo:
    exists: bool
    latest_version: Optional[str] = None
    version_exists: Optional[bool] = None
    created: Optional[datetime] = None          # date de la 1re publication
    release_count: Optional[int] = None
    has_install_scripts: Optional[bool] = None  # npm : preinstall/postinstall
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Infos de réputation transmises au moteur de scoring (Donia)."""
        return {
            "exists": self.exists,
            "latest_version": self.latest_version,
            "version_exists": self.version_exists,
            "first_release": self.created.isoformat(timespec="seconds") if self.created else None,
            "age_days": (datetime.now(timezone.utc) - self.created).days if self.created else None,
            "release_count": self.release_count,
            "has_install_scripts": self.has_install_scripts,
        }


def _parse_date(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def fetch_registry(ref: PackageRef, timeout: float = 1.5) -> RegistryInfo:
    if ref.ecosystem == PYPI:
        data = _http_json(f"https://pypi.org/pypi/{urllib.parse.quote(ref.name)}/json", timeout)
        if data is None:
            return RegistryInfo(exists=False)
        releases = data.get("releases", {}) or {}
        dates = [
            _parse_date(files[0].get("upload_time_iso_8601"))
            for files in releases.values() if files
        ]
        dates = [d for d in dates if d]
        return RegistryInfo(
            exists=True,
            latest_version=data.get("info", {}).get("version"),
            version_exists=(ref.version in releases) if ref.version else None,
            created=min(dates) if dates else None,
            release_count=len(releases),
            extra={"summary": data.get("info", {}).get("summary")},
        )

    if ref.ecosystem == NPM:
        name = urllib.parse.quote(ref.name, safe="@")
        data = _http_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}", timeout)
        if data is None:
            return RegistryInfo(exists=False)
        latest = (data.get("dist-tags") or {}).get("latest")
        versions = data.get("versions") or {}
        target = versions.get(ref.version or latest) or {}
        scripts = target.get("scripts") or {}
        return RegistryInfo(
            exists=True,
            latest_version=latest,
            version_exists=(ref.version in versions) if ref.version else None,
            created=_parse_date((data.get("time") or {}).get("created")),
            release_count=len(versions),
            has_install_scripts=any(k in scripts for k in ("preinstall", "install", "postinstall")),
            extra={"install_scripts": {k: v for k, v in scripts.items() if k in ("preinstall", "install", "postinstall")}},
        )
    raise SourceError(f"écosystème non géré : {ref.ecosystem}")


# --------------------------------------------------------------------- OSV

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM", "LOW": "LOW",
}


def _severity_from_cvss_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def cvss3_base_score(vector: str) -> Optional[float]:
    """Score de base CVSS v3.x à partir du vecteur (spécification FIRST)."""
    import math

    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    except (KeyError, ValueError):
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
    return math.ceil(raw * 10 - 1e-9) / 10  # arrondi supérieur à 1 décimale


# « Malicious code in x », « Malicious Package in x », « Embedded Malicious Code in x »,
# « x is malware », « backdoor » ; mais PAS « ... when compiling crafted malicious code »
# (faille de Babel) ni « credentials leak via malicious URLs » (faille de requests)
_MALWARE_RE = re.compile(r"\bmalware\b|^malicious (code|package|version|release|dependency)\b"
                         r"|embedded malicious code|contains malicious (code|software)|\bbackdoor")


def is_malware(v: dict) -> bool:
    ids = [v.get("id", ""), *(v.get("aliases") or [])]
    if any(i.startswith("MAL-") for i in ids):
        return True
    if "CWE-506" in ((v.get("database_specific") or {}).get("cwe_ids") or []):
        return True  # CWE-506 = code malveillant embarqué
    text = (v.get("summary") or "").lower()
    # "Malicious Package in x", "Embedded Malicious Code in x", "x is malware"
    # mais PAS "credentials leak via malicious URLs" (faille classique)
    return bool(_MALWARE_RE.search(text))


def normalize_osv_vuln(v: dict) -> dict:
    """Convertit une entrée OSV au format ``vulns`` du JSON commun."""
    vid = v.get("id", "?")
    aliases = v.get("aliases") or []
    malware = is_malware(v)

    sev, cvss = "UNKNOWN", None
    ds = v.get("database_specific") or {}
    if isinstance(ds.get("severity"), str):
        sev = _SEVERITY_MAP.get(ds["severity"].upper(), "UNKNOWN")
    for s in v.get("severity") or []:
        score = cvss3_base_score(s.get("score", ""))
        if score is not None:
            cvss = score
            if sev == "UNKNOWN":
                sev = _severity_from_cvss_score(score)
            break
    if malware:
        sev = "CRITICAL"

    fixed = []
    for aff in v.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])

    cve = next((a for a in [vid, *aliases] if a.startswith("CVE-")), None)
    return {
        "id": vid,
        "cve": cve,
        "aliases": aliases,
        "type": "malware" if malware else "vulnerability",
        "severity": sev,
        "cvss": cvss,
        "summary": (v.get("summary") or (v.get("details") or "")[:200]).strip(),
        "fixed_in": sorted(set(fixed))[:3],
        "source": "osv.dev",
        "detected_by": ["osv.dev"],
        "url": f"https://osv.dev/vulnerability/{vid}",
    }


_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def dedupe(vulns: list[dict]) -> list[dict]:
    """Fusionne les doublons (GHSA-x et PYSEC-y décrivent souvent la même faille)."""
    kept: list[dict] = []
    for v in vulns:
        keys = {v["id"], *v.get("aliases", [])}
        twin = next((k for k in kept if keys & {k["id"], *k.get("aliases", [])}), None)
        if twin is None:
            kept.append(v)
            continue
        better = v if (_SEV_RANK[v["severity"]], v["id"].startswith("GHSA")) > (_SEV_RANK[twin["severity"]], twin["id"].startswith("GHSA")) else twin
        other = twin if better is v else v
        merged = dict(better)
        merged["aliases"] = sorted(({*better.get("aliases", []), *other.get("aliases", []), other["id"]}) - {better["id"]})
        merged["cve"] = better.get("cve") or other.get("cve")
        merged["cvss"] = better.get("cvss") or other.get("cvss")
        merged["type"] = "malware" if "malware" in (v["type"], twin["type"]) else better["type"]
        if merged["type"] == "malware":
            merged["severity"] = "CRITICAL"
        merged["fixed_in"] = sorted({*better["fixed_in"], *other["fixed_in"]})[:3]
        merged["detected_by"] = sorted({*better.get("detected_by", [better["source"]]),
                                        *other.get("detected_by", [other["source"]])})
        kept[kept.index(twin)] = merged
    return kept


def query_osv(ref: PackageRef, version: Optional[str], timeout: float = 1.5) -> list[dict]:
    payload: dict = {"package": {"name": ref.name, "ecosystem": ref.ecosystem}}
    if version:
        payload["version"] = version
    data = _http_json(OSV_QUERY_URL, timeout, payload) or {}
    vulns = data.get("vulns") or []
    if not version:
        # Sans version on ne garde que les paquets malveillants (sinon on
        # remonterait toutes les failles historiques, même corrigées).
        vulns = [v for v in vulns if is_malware(v)]
    return [normalize_osv_vuln(v) for v in vulns]


OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


def query_osv_ids(ref: PackageRef, version: Optional[str], timeout: float = 1.5) -> list[str]:
    """Identifiants seuls (réponse ~100 fois plus légère) : filet de sécurité
    quand la requête détaillée n'arrive pas dans le budget de temps."""
    q: dict = {"package": {"name": ref.name, "ecosystem": ref.ecosystem}}
    if version:
        q["version"] = version
    data = _http_json(OSV_BATCH_URL, timeout, {"queries": [q]}) or {}
    results = data.get("results") or [{}]
    return [v["id"] for v in (results[0].get("vulns") or []) if "id" in v]


def findings_from_ids(ids: list[str], version: Optional[str]) -> list[dict]:
    """Alertes minimales à partir des seuls identifiants OSV."""
    out = []
    for vid in ids:
        malware = vid.startswith("MAL-")
        if not version and not malware:
            continue  # sans version : seuls les malwares sont pertinents
        out.append({
            "id": vid, "cve": vid if vid.startswith("CVE-") else None, "aliases": [],
            "type": "malware" if malware else "vulnerability",
            "severity": "CRITICAL" if malware else "UNKNOWN", "cvss": None,
            "summary": "Paquet malveillant connu (base OpenSSF/OSV)" if malware
                       else "Vulnérabilité connue (détails non récupérés dans le délai)",
            "fixed_in": [], "source": "osv.dev", "detected_by": ["osv.dev"],
            "url": f"https://osv.dev/vulnerability/{vid}",
        })
    return out


# ------------------------------------------------- OSV par lots (gros projets)

_VULN_CACHE: dict[str, dict] = {}


def query_osv_batch(refs: list[PackageRef], timeout: float = 30.0) -> list[list[str]]:
    """Identifiants OSV pour des centaines de composants en quelques requêtes
    (1 000 composants par requête). Résultat aligné sur ``refs``."""
    out: list[list[str]] = []
    for i in range(0, len(refs), 1000):
        chunk = refs[i:i + 1000]
        queries = []
        for r in chunk:
            q: dict = {"package": {"name": r.name, "ecosystem": r.ecosystem}}
            if r.version:
                q["version"] = r.version
            queries.append(q)
        data = _http_json(OSV_BATCH_URL, timeout, {"queries": queries}) or {}
        results = data.get("results") or []
        for j in range(len(chunk)):
            res = results[j] if j < len(results) else {}
            out.append([v["id"] for v in (res.get("vulns") or []) if "id" in v])
    return out


def get_osv_vuln(vid: str, timeout: float = 10.0) -> Optional[dict]:
    if vid not in _VULN_CACHE:
        data = _http_json(f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid)}", timeout)
        if data is None:
            return None
        _VULN_CACHE[vid] = data
    return _VULN_CACHE[vid]
