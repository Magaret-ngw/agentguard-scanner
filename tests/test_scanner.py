"""Tests hors-ligne du scanner (le réseau est simulé).

Lancer : python -m pytest -q
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agentguard_scanner import core, sources, tools, typosquat
from agentguard_scanner.parser import NPM, PYPI, PackageRef, parse_install_command

FIXTURES = Path(__file__).parent / "fixtures"


# ------------------------------------------------------------------ parseur

@pytest.mark.parametrize("cmd,expected", [
    ("pip install reqeusts", [("reqeusts", None, PYPI)]),
    ("pip3 install requests==2.19.0 flask>=2", [("requests", "2.19.0", PYPI), ("flask", None, PYPI)]),
    ("python3 -m pip install -U --index-url https://x.org/simple numpy", [("numpy", None, PYPI)]),
    ("sudo pip install 'uvicorn[standard]==0.30.0'", [("uvicorn", "0.30.0", PYPI)]),
    ("cd app && uv pip install httpx; echo ok", [("httpx", None, PYPI)]),
    ("npm install lodash@4.17.15", [("lodash", "4.17.15", NPM)]),
    ("npm i -D @types/node@20.1.0 chalk@^5", [("@types/node", "20.1.0", NPM), ("chalk", None, NPM)]),
    ("yarn add react", [("react", None, NPM)]),
    ("npx create-react-app demo", [("create-react-app", None, NPM)]),
    ("pip install .", []),
    ("pip install git+https://github.com/x/y.git", []),
    ("ls -la && git status", []),
    ("pip list", []),
    # Windows
    ("py -m pip install requests", [("requests", None, PYPI)]),
    ("py -3.12 -m pip install flask==2.0.0", [("flask", "2.0.0", PYPI)]),
    (r"C:\Python312\python.exe -m pip install numpy", [("numpy", None, PYPI)]),
    (r".venv\Scripts\pip.exe install reqeusts", [("reqeusts", None, PYPI)]),
    ("npm.cmd install lodash", [("lodash", None, NPM)]),
])
def test_parse_install_command(cmd, expected):
    got = [(r.name, r.version, r.ecosystem) for r in parse_install_command(cmd)]
    assert got == expected


def test_parse_requirements_file(tmp_path):
    (tmp_path / "requirements.txt").write_text("# deps\nrequests==2.19.0\nflask\n-e .\n")
    refs = parse_install_command("pip install -r requirements.txt", cwd=str(tmp_path))
    assert [(r.name, r.version) for r in refs] == [("requests", "2.19.0"), ("flask", None)]


# ------------------------------------------------------------ typosquatting

@pytest.mark.parametrize("name,eco,target", [
    ("reqeusts", PYPI, "requests"),      # transposition
    ("requets", PYPI, "requests"),       # lettre manquante
    ("numpyy", PYPI, "numpy"),           # lettre en trop
    ("c0lorama", PYPI, "colorama"),      # homoglyphe
    ("python_dateutil", PYPI, None),     # même paquet (normalisation PEP 503)
    ("pythondateutil", PYPI, "python-dateutil"),
    ("crossenv", NPM, "cross-env"),
    ("lodahs", NPM, "lodash"),
    ("requests-python", PYPI, "requests"),
    ("requests", PYPI, None),
    ("flask-login", PYPI, None),
    ("my-internal-lib", PYPI, None),
])
def test_typosquat(name, eco, target):
    hit = typosquat.check(name, eco)
    assert (hit.target if hit else None) == target


def test_damerau_levenshtein():
    assert typosquat.damerau_levenshtein("reqeusts", "requests") == 1
    assert typosquat.damerau_levenshtein("abc", "abc") == 0
    assert typosquat.damerau_levenshtein("kitten", "sitting") == 3


# --------------------------------------------------------------------- OSV

def test_cvss3():
    assert sources.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert sources.cvss3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N") == 8.6
    assert sources.cvss3_base_score("CVSS:4.0/AV:N") is None


def test_normalize_and_dedupe():
    raw = json.loads((FIXTURES / "osv_jinja2.json").read_text())["vulns"]
    vulns = sources.dedupe([sources.normalize_osv_vuln(v) for v in raw])
    assert len(vulns) == 2  # 4 entrées OSV -> 2 failles réelles
    first = next(v for v in vulns if v["cve"] == "CVE-2019-10906")
    assert first["severity"] == "HIGH" and "PYSEC-2019-217" in first["aliases"]


def test_malware_detection():
    v = sources.normalize_osv_vuln({"id": "GHSA-x", "summary": "crossenv is malware",
                                    "database_specific": {"severity": "HIGH"}})
    assert v["type"] == "malware" and v["severity"] == "CRITICAL"
    assert sources.is_malware({"id": "MAL-2025-1"})
    assert sources.is_malware({"id": "GHSA-y", "database_specific": {"cwe_ids": ["CWE-506"]}})
    assert sources.is_malware({"id": "GHSA-z", "summary": "Embedded Malicious Code in ctx"})
    # faux positif à éviter : une faille normale qui mentionne des URL malveillantes
    assert not sources.is_malware({"id": "GHSA-9hjg-9r4m-mvj7",
                                   "summary": "Requests vulnerable to .netrc credentials leak via malicious URLs"})


# --------------------------------------------------- scan complet (simulé)

@pytest.fixture
def fake_network(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(core, "OFFLINE", False)
    registry = {
        "requests": sources.RegistryInfo(True, "2.32.3", None, datetime(2011, 2, 14, tzinfo=timezone.utc), 150),
        "lodash": sources.RegistryInfo(True, "4.17.21", True, datetime(2012, 4, 23, tzinfo=timezone.utc), 114),
        "brand-new-pkg": sources.RegistryInfo(True, "0.0.1", None, datetime.now(timezone.utc) - timedelta(days=3), 1,
                                              has_install_scripts=True, extra={"install_scripts": {"postinstall": "node x.js"}}),
    }
    osv = {("lodash", "4.17.15"): [sources.normalize_osv_vuln({
        "id": "GHSA-p6mc-m468-83gw", "aliases": ["CVE-2020-8203"], "summary": "Prototype Pollution in lodash",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]})]}
    monkeypatch.setattr(sources, "fetch_registry", lambda ref, timeout=1.5: registry.get(ref.name, sources.RegistryInfo(False)))
    monkeypatch.setattr(sources, "query_osv", lambda ref, version, timeout=1.5: osv.get((ref.name, version), []))
    monkeypatch.setattr(sources, "query_osv_ids", lambda ref, version, timeout=1.5: [])
    monkeypatch.setattr(sources, "query_osv_batch", lambda refs, timeout=30.0: [[] for _ in refs])


def _types(pkg):
    return {v["type"] for v in pkg["vulns"]}


def test_scan_typosquat_unknown(fake_network):
    res = core.scan_command("pip install reqeusts")
    pkg = res["packages"][0]
    assert pkg["package"] == "reqeusts"
    assert _types(pkg) == {"typosquat", "unknown_package"}
    assert next(v for v in pkg["vulns"] if v["type"] == "typosquat")["suggestion"] == "requests"


def test_scan_clean_package_resolves_latest(fake_network):
    pkg = core.scan_command("pip install requests")["packages"][0]
    assert pkg["vulns"] == [] and pkg["resolved_version"] == "2.32.3"


def test_scan_known_vuln(fake_network):
    pkg = core.scan_command("npm install lodash@4.17.15")["packages"][0]
    assert pkg["vulns"][0]["cve"] == "CVE-2020-8203"
    assert pkg["vulns"][0]["fixed_in"] == ["4.17.19"]


def test_scan_new_package_with_script(fake_network):
    pkg = core.scan_command("npm install brand-new-pkg")["packages"][0]
    assert _types(pkg) == {"new_package", "install_script"}


def test_not_an_install(fake_network):
    res = core.scan_command("rm -rf build")
    assert res["is_install"] is False and res["packages"] == []


def test_common_json_contract(fake_network):
    """Le format attendu par Donia (scoring) et Axel (décision)."""
    pkg = core.scan_command("pip install reqeusts")["packages"][0]
    assert {"package", "vulns"} <= pkg.keys()
    for v in pkg["vulns"]:
        assert {"id", "type", "severity", "summary", "source"} <= v.keys()
        assert v["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}


def test_network_failure_never_crashes(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(core, "OFFLINE", False)

    def boom(*a, **k):
        raise sources.SourceError("pas de réseau")
    monkeypatch.setattr(sources, "fetch_registry", boom)
    monkeypatch.setattr(sources, "query_osv", boom)
    monkeypatch.setattr(sources, "query_osv_ids", boom)
    pkg = core.scan_command("pip install reqeusts")["packages"][0]
    assert _types(pkg) == {"typosquat"}          # le contrôle local fonctionne toujours
    assert len(pkg["errors"]) == 2


def test_budget_respected(monkeypatch, tmp_path):
    import time
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(sources, "fetch_registry", lambda *a, **k: time.sleep(3))
    monkeypatch.setattr(sources, "query_osv", lambda *a, **k: time.sleep(3))
    monkeypatch.setattr(sources, "query_osv_ids", lambda *a, **k: time.sleep(3))
    t0 = time.monotonic()
    pkg = core.scan_package(PackageRef("requests", None, PYPI), budget_s=0.5)
    assert time.monotonic() - t0 < 1.0
    assert any("délai" in e for e in pkg["errors"])


# ------------------------------------------------------------ Trivy / Syft

def test_parse_trivy_report():
    report = json.loads((FIXTURES / "trivy_report.json").read_text())
    pkgs = tools.parse_trivy_report(report)
    jinja = next(p for p in pkgs if p["package"] == "jinja2")
    assert jinja["ecosystem"] == PYPI
    assert {v["id"] for v in jinja["vulns"]} == {"CVE-2019-10906", "CVE-2024-22195"}
    first = next(v for v in jinja["vulns"] if v["id"] == "CVE-2019-10906")
    assert first["aliases"] == ["GHSA-462w-v97r-4m45"] and first["cvss"] == 8.6 and first["fixed_in"] == ["2.10.1"]
    assert next(p for p in pkgs if p["package"] == "lodash")["ecosystem"] == NPM


def test_sbom_components():
    sbom = json.loads((FIXTURES / "syft_sbom.json").read_text())
    comps = tools.sbom_components(sbom)
    flask = next(c for c in comps if c["name"] == "flask")
    assert flask["version"] == "2.0.0" and flask["ecosystem"] == PYPI and flask["found_in"] == "/requirements.txt"
    assert any(c["name"] == "@types/node" and c["ecosystem"] == NPM for c in comps)  # paquet scopé npm


def test_scan_project_fallback_without_tools(fake_network, monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "available", lambda t: False)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests\nreqeusts\n")
    (proj / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.17.0"}}))
    (proj / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}))
    res = core.scan_project(str(proj), include_imports=False)
    assert res["engine"] == "osv+agentguard"
    names = {p["package"]: p for p in res["packages"]}
    assert set(names) == {"requests", "reqeusts", "lodash"}
    assert names["lodash"]["version"] == "4.17.15" and names["lodash"]["vulns"]


def test_slow_osv_falls_back_to_ids_and_still_catches_malware(monkeypatch, tmp_path):
    """Réponse détaillée trop lente (ex. 330 Ko pour axios) : le malware est quand
    même signalé grâce à la requête « identifiants seuls »."""
    import time
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(sources, "fetch_registry", lambda *a, **k: sources.RegistryInfo(True, "1.14.1", True))
    monkeypatch.setattr(sources, "query_osv", lambda *a, **k: time.sleep(3))
    monkeypatch.setattr(sources, "query_osv_ids", lambda *a, **k: ["GHSA-3g43-6gmg-66jw", "MAL-2026-2307"])
    t0 = time.monotonic()
    pkg = core.scan_package(PackageRef("axios", "1.14.1", NPM), budget_s=0.6)
    assert time.monotonic() - t0 < 1.0
    mal = next(v for v in pkg["vulns"] if v["id"] == "MAL-2026-2307")
    assert mal["type"] == "malware" and mal["severity"] == "CRITICAL"
    assert any("identifiants" in e for e in pkg["errors"])
