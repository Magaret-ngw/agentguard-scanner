"""Tests du moteur v2 : pipeline Syft -> Trivy (vrais sous-processus avec de
faux exécutables), dependency confusion, imports du code, rapports."""

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from agentguard_scanner import confusion, core, imports, report, sources, tools
from agentguard_scanner.parser import NPM, PYPI, PackageRef

FIXTURES = Path(__file__).parent / "fixtures"


# --------------------------------------------- faux binaires trivy / syft

@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """Crée de faux exécutables `trivy` et `syft` qui renvoient les fixtures
    et enregistrent leurs arguments (pour vérifier les options passées)."""
    if sys.platform == "win32":
        pytest.skip("faux exécutables POSIX ; sous Windows, tester avec les vrais Trivy et Syft")
    log = tmp_path / "calls.log"
    for name, fixture in (("trivy", "trivy_report.json"), ("syft", "syft_sbom.json")):
        script = tmp_path / name
        script.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"open({str(log)!r}, 'a').write({name!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n"
            f"sys.stdout.write(open({str(FIXTURES / fixture)!r}).read())\n"
        )
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(tools, "TRIVY_BIN", str(tmp_path / "trivy"))
    monkeypatch.setattr(tools, "SYFT_BIN", str(tmp_path / "syft"))
    monkeypatch.setattr(tools, "TRIVY_SERVER", None)
    return log


@pytest.fixture
def offline_registry(monkeypatch, tmp_path):
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(core, "OFFLINE", False)
    known = {"flask": "3.1.0", "jinja2": "3.1.4", "lodash": "4.17.21", "@types/node": "26.0.0",
             "requests": "2.32.3", "pyyaml": "6.0.2", "express": "5.0.0", "acme-billing": "99.0.0"}
    monkeypatch.setattr(sources, "fetch_registry", lambda ref, timeout=1.5: sources.RegistryInfo(
        ref.name.lower() in known, known.get(ref.name.lower()), True if ref.version else None, None, 10))
    monkeypatch.setattr(sources, "query_osv", lambda ref, version, timeout=1.5: [])
    monkeypatch.setattr(sources, "query_osv_ids", lambda ref, version, timeout=1.5: [])
    monkeypatch.setattr(sources, "query_osv_batch", lambda refs, timeout=30.0: [[] for _ in refs])


def test_project_pipeline_syft_then_trivy(fake_tools, offline_registry, tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text("flask==2.0.0\njinja2==2.10\n")
    res = core.scan_project(str(proj), include_imports=False)
    calls = fake_tools.read_text().splitlines()
    assert calls[0].startswith("syft scan dir:") and "cyclonedx-json" in calls[0]
    assert calls[1].startswith("trivy sbom") and "--skip-db-update" in calls[1]  # Trivy lit le SBOM de Syft
    assert res["engine"].startswith("syft+trivy")
    assert res["sbom"]["bomFormat"] == "CycloneDX"
    jinja = next(p for p in res["packages"] if p["package"] == "jinja2")
    assert {"CVE-2019-10906", "CVE-2024-22195"} <= {v["id"] for v in jinja["vulns"]}
    assert jinja["found_in"] == ["/requirements.txt"]
    assert res["summary"]["by_severity"]["HIGH"] >= 1


def test_trivy_server_mode(fake_tools, offline_registry, monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "TRIVY_SERVER", "http://trivy:4954")
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "requirements.txt").write_text("jinja2==2.10\n")
    core.scan_project(str(tmp_path / "p"), include_imports=False)
    trivy_call = next(l for l in fake_tools.read_text().splitlines() if l.startswith("trivy"))
    assert "--server http://trivy:4954" in trivy_call and "--skip-db-update" not in trivy_call


def test_command_mode_uses_tools_in_parallel(fake_tools, offline_registry):
    res = core.scan_command("pip install jinja2==2.10", budget_s=5)
    calls = fake_tools.read_text()
    assert "trivy fs" in calls and "syft scan" in calls
    assert "trivy" in res["engine"] and "syft" in res["engine"]
    jinja = res["packages"][0]
    assert any(v["id"] == "CVE-2019-10906" for v in jinja["vulns"])


def test_materialize_writes_pinned_manifests(tmp_path):
    refs = [PackageRef("requests", None, PYPI), PackageRef("lodash", "4.17.15", NPM)]
    files = tools.materialize(refs, {(PYPI, "requests"): "2.32.3"}, str(tmp_path))
    assert set(files) == {"requirements.txt", "package.json", "package-lock.json"}
    assert (tmp_path / "requirements.txt").read_text() == "requests==2.32.3\n"
    lock = json.loads((tmp_path / "package-lock.json").read_text())
    assert lock["packages"]["node_modules/lodash"]["version"] == "4.17.15"


def test_missing_tools_fall_back_cleanly(offline_registry, monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "TRIVY_BIN", "/nonexistent/trivy")
    monkeypatch.setattr(tools, "SYFT_BIN", "/nonexistent/syft")
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    res = core.scan_project(str(tmp_path), include_imports=False)
    assert res["engine"] == "osv+agentguard"
    assert any("trivy n'est pas installé" in e for e in res["errors"])


def test_trivy_malware_cwe_is_critical():
    pkgs = tools.parse_trivy_report({"Results": [{"Type": "npm", "Vulnerabilities": [
        {"VulnerabilityID": "GHSA-xxxx", "PkgName": "evil", "InstalledVersion": "1.0.0",
         "Severity": "HIGH", "CweIDs": ["CWE-506"], "Title": "Embedded malicious code"}]}]})
    assert pkgs[0]["vulns"][0]["type"] == "malware" and pkgs[0]["vulns"][0]["severity"] == "CRITICAL"


def test_trivy_and_osv_results_are_merged_not_duplicated():
    pkg = {"package": "jinja2", "ecosystem": PYPI, "version": "2.10", "resolved_version": "2.10", "vulns": [
        {"id": "GHSA-462w-v97r-4m45", "aliases": ["CVE-2019-10906"], "cve": "CVE-2019-10906", "type": "vulnerability",
         "severity": "HIGH", "cvss": 8.6, "summary": "x", "fixed_in": ["2.10.1"], "source": "osv.dev",
         "detected_by": ["osv.dev"]}]}
    trivy_pkgs = tools.parse_trivy_report(json.loads((FIXTURES / "trivy_report.json").read_text()))
    merged = core._merge_tool_results([pkg], trivy_pkgs)
    jinja = merged[0]
    ids = [v["id"] for v in jinja["vulns"]]
    assert len([i for i in ids if i in ("GHSA-462w-v97r-4m45", "CVE-2019-10906")]) == 1
    both = next(v for v in jinja["vulns"] if "CVE-2019-10906" in (v["id"], v.get("cve")))
    assert both["detected_by"] == ["osv.dev", "trivy"]


# ------------------------------------------------- dependency confusion

def test_extra_index_url_in_command():
    f = confusion.check_command("pip install --extra-index-url https://pkgs.acme.local/simple acme-billing")
    assert f and f[0]["type"] == "dependency_confusion_config" and f[0]["cve"] == "CVE-2018-20225"
    assert confusion.check_command("PIP_EXTRA_INDEX_URL=https://x/simple pip install y")
    assert not confusion.check_command("pip install --index-url https://pkgs.acme.local/simple acme-billing")


def test_internal_package_exists_publicly_is_critical():
    policy = {"internal_packages": ["acme-*"], "internal_scopes": ["@acme"]}
    f = confusion.check_package(PackageRef("acme-billing", None, PYPI), True, policy)
    assert f[0]["type"] == "dependency_confusion" and f[0]["severity"] == "CRITICAL"
    f = confusion.check_package(PackageRef("@acme/ui", None, NPM), False, policy)
    assert f[0]["type"] == "internal_name_unclaimed"
    assert confusion.check_package(PackageRef("requests", None, PYPI), True, policy) == []


def test_project_config_detection(tmp_path):
    (tmp_path / "requirements.txt").write_text("--extra-index-url https://pkgs.acme.local/simple\nacme-core==1.0\n")
    (tmp_path / "pip.conf").write_text("[global]\nextra-index-url = https://pkgs.acme.local/simple\n")
    (tmp_path / ".npmrc").write_text("registry=https://npm.acme.local/\n")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"acme-ui": "1.0.0", "@acme/core": "1.0.0"}}))
    types = [f["type"] for f in confusion.check_project_config(tmp_path)]
    assert types.count("dependency_confusion_config") == 3  # requirements, pip.conf, acme-ui sans scope


def test_scan_command_with_internal_policy(offline_registry):
    res = core.scan_command("pip install acme-billing", policy={"internal_packages": ["acme-*"]}, use_tools=False)
    types = {v["type"] for v in res["packages"][0]["vulns"]}
    assert "dependency_confusion" in types


# ------------------------------------------------------- imports du code

def test_python_imports_and_mapping(tmp_path):
    (tmp_path / "app.py").write_text("import os\nimport cv2\nfrom sklearn.svm import SVC\nimport yaml\n"
                                     "import helpers\nfrom . import x\nimport reqeusts\n")
    (tmp_path / "helpers.py").write_text("")
    found = {u.ref.name: u for u in imports.scan_imports(str(tmp_path))}
    assert set(found) == {"opencv-python", "scikit-learn", "pyyaml", "reqeusts"}  # ni os, ni module local
    assert found["opencv-python"].guessed is False and found["reqeusts"].guessed is True
    assert found["pyyaml"].locations == ["app.py:4"]


def test_notebook_and_shell_installs(tmp_path):
    nb = {"cells": [{"cell_type": "code", "source": ["!pip install colourama==0.1\n", "import pandas as pd\n"]}]}
    (tmp_path / "a.ipynb").write_text(json.dumps(nb))
    (tmp_path / "setup.sh").write_text("#!/bin/sh\nnpm install lodahs\n")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nRUN pip install flask==2.0.0\n")
    found = {u.ref.name: u for u in imports.scan_imports(str(tmp_path))}
    assert found["colourama"].how == "install-cmd" and found["colourama"].ref.version == "0.1"
    assert "pandas" in found and "lodahs" in found
    assert found["flask"].locations == ["Dockerfile:2"]


def test_js_imports(tmp_path):
    (tmp_path / "s.ts").write_text('import express from "express";\nconst a = require("axios")\n'
                                   'import fs from "node:fs";\nimport x from "./local";\nimport "@scope/pkg/sub";\n'
                                   'const p = require("path");\n')
    names = {u.ref.name for u in imports.scan_imports(str(tmp_path))}
    assert names == {"express", "axios", "@scope/pkg"}


def test_undeclared_dependencies_in_project(offline_registry, tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
    (tmp_path / "main.py").write_text("import requests\nimport yaml\n")
    res = core.scan_project(str(tmp_path), use_tools=False)
    pk = {p["package"]: p for p in res["packages"]}
    assert pk["requests"]["declared"] is True
    assert pk["pyyaml"]["declared"] is False
    assert any(v["type"] == "undeclared_dependency" for v in pk["pyyaml"]["vulns"])
    assert res["undeclared_count"] == 1


# ------------------------------------------------------------- rapports

def _sample_result():
    return {"engine": "syft+trivy+osv", "scan_ms": 1200, "project_findings": [],
            "packages": [{"package": "jinja2", "ecosystem": PYPI, "version": "2.10", "resolved_version": "2.10",
                          "found_in": ["/requirements.txt"], "vulns": [
                              {"id": "CVE-2019-10906", "type": "vulnerability", "severity": "HIGH", "source": "trivy",
                               "summary": "sandbox escape", "fixed_in": ["2.10.1"], "url": None}]},
                         {"package": "reqeusts", "ecosystem": PYPI, "version": None, "imports": {"locations": ["app.py:7"]},
                          "vulns": [{"id": "AG-TYPOSQUAT", "type": "typosquat", "severity": "HIGH",
                                     "source": "agentguard", "summary": "ressemble à requests", "fixed_in": [],
                                     "suggestion": "requests"}]}],
            "summary": {"packages": 2, "packages_at_risk": 2,
                        "by_severity": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}}}


def test_sarif_structure():
    sarif = report.to_sarif(_sample_result())
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "AgentGuard"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"CVE-2019-10906", "agentguard/typosquat"}
    loc = run["results"][1]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py" and loc["region"]["startLine"] == 7
    assert run["results"][0]["level"] == "error"


def test_markdown_and_exit_code():
    md = report.to_markdown(_sample_result())
    assert "jinja2@2.10" in md and "→ `requests`" in md
    assert report.exit_code(_sample_result(), "HIGH") == 1
    assert report.exit_code(_sample_result(), "CRITICAL") == 0
    assert report.exit_code(_sample_result(), None) == 0


def test_outputs_match_common_json_schema(offline_registry, tmp_path):
    """Le contrat avec le scoring (Donia) et la décision (Axel) est respecté."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).parents[1] / "schema" / "package-result.schema.json").read_text())
    (tmp_path / "requirements.txt").write_text("--extra-index-url https://pkgs.acme.local/simple\nflask==2.0.0\n")
    (tmp_path / "app.py").write_text("import yaml\nimport reqeusts\n")
    res = core.scan_project(str(tmp_path), use_tools=False, policy={"internal_packages": ["acme-*"]})
    cmd = core.scan_command("pip install reqeusts acme-billing", use_tools=False, policy={"internal_packages": ["acme-*"]})
    for pkg in res["packages"] + cmd["packages"]:
        jsonschema.validate(pkg, schema)


def _slow_tool(tmp_path, name, fixture, sleep_s):
    script = tmp_path / f"slow-{name}"
    script.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\n"
        f"time.sleep({sleep_s})\n"
        f"sys.stdout.write(open({str(FIXTURES / fixture)!r}).read())\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


@pytest.mark.skipif(sys.platform == "win32", reason="faux exécutables POSIX")
def test_command_trivy_runs_in_parallel_with_osv(monkeypatch, tmp_path):
    """Version précisée : Trivy (0,6 s) et OSV (0,6 s) tournent en même temps."""
    import time
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(tools, "TRIVY_SERVER", None)
    monkeypatch.setattr(tools, "TRIVY_BIN", _slow_tool(tmp_path, "trivy", "trivy_report.json", 0.6))
    monkeypatch.setattr(tools, "SYFT_BIN", "/nonexistent/syft")
    monkeypatch.setattr(sources, "fetch_registry", lambda *a, **k: (time.sleep(0.6), sources.RegistryInfo(True, "3.1.4", True))[1])
    monkeypatch.setattr(sources, "query_osv", lambda *a, **k: (time.sleep(0.6), [])[1])
    monkeypatch.setattr(sources, "query_osv_ids", lambda *a, **k: [])
    t0 = time.monotonic()
    res = core.scan_command("pip install jinja2==2.10", budget_s=1.8)
    elapsed = time.monotonic() - t0
    assert "trivy" in res["engine"]
    assert any(v["id"] == "CVE-2019-10906" for v in res["packages"][0]["vulns"])
    assert elapsed < 1.1, elapsed  # en série, il faudrait au moins 1,2 s


@pytest.mark.skipif(sys.platform == "win32", reason="faux exécutables POSIX")
def test_slow_syft_never_delays_the_verdict(monkeypatch, tmp_path):
    import time
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(tools, "TRIVY_SERVER", None)
    monkeypatch.setattr(tools, "TRIVY_BIN", _slow_tool(tmp_path, "trivy", "trivy_report.json", 0.2))
    monkeypatch.setattr(tools, "SYFT_BIN", _slow_tool(tmp_path, "syft", "syft_sbom.json", 3))
    monkeypatch.setattr(sources, "fetch_registry", lambda *a, **k: sources.RegistryInfo(True, "3.1.4", True))
    monkeypatch.setattr(sources, "query_osv", lambda *a, **k: [])
    monkeypatch.setattr(sources, "query_osv_ids", lambda *a, **k: [])
    t0 = time.monotonic()
    res = core.scan_command("pip install jinja2==2.10", budget_s=1.8)
    assert time.monotonic() - t0 < 1.0
    assert res["engine"] == "trivy+osv"
    assert any("syft" in e and "verdict" in e for e in res["errors"])


def test_tool_discovery_in_agentguard_folder(monkeypatch, tmp_path):
    folder = tmp_path / "agentguard" / "bin"
    folder.mkdir(parents=True)
    exe = folder / ("trivy.exe" if sys.platform == "win32" else "trivy")
    exe.write_text("")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("AGENTGUARD_TRIVY_BIN", raising=False)
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    assert tools._find_bin("trivy") == str(exe)


# ------------------------------------------- fichiers de verrouillage (transitives)

def test_npm_lockfile_v2_with_transitive_and_scoped(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 2, "packages": {
        "": {"name": "p"}, "node_modules/a": {"version": "1.0.0"},
        "node_modules/a/node_modules/b": {"version": "2.0.0"}, "node_modules/@s/c": {"version": "3.0.0"},
        "node_modules/linked": {"link": True}}}))
    got = {(r.name, r.version) for r, _ in core._refs_from_lockfiles(tmp_path)}
    assert got == {("a", "1.0.0"), ("b", "2.0.0"), ("@s/c", "3.0.0")}


def test_npm_v1_poetry_and_pipfile_locks(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "x": {"version": "1.0.0", "dependencies": {"y": {"version": "0.1.0"}}}}}))
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "django"\nversion = "3.2"\n')
    (tmp_path / "Pipfile.lock").write_text(json.dumps({"default": {"requests": {"version": "==2.19.0"}}, "develop": {}}))
    got = {(r.name, r.version, r.ecosystem) for r, _ in core._refs_from_lockfiles(tmp_path)}
    assert got == {("x", "1.0.0", NPM), ("y", "0.1.0", NPM), ("django", "3.2", PYPI), ("requests", "2.19.0", PYPI)}


def test_transitive_malware_found_through_bulk_osv(offline_registry, monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4.17.21"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {}, "node_modules/lodash": {"version": "4.17.21"},
        "node_modules/evil-dep": {"version": "6.6.6"},
        "node_modules/x/node_modules/lodash": {"version": "4.17.15"}}}))
    monkeypatch.setattr(sources, "query_osv_batch",
                        lambda refs, timeout=30.0: [["MAL-2026-1"] if r.name == "evil-dep" else [] for r in refs])
    monkeypatch.setattr(sources, "get_osv_vuln",
                        lambda vid, timeout=10.0: {"id": vid, "summary": "Malicious code in evil-dep (npm)"})
    res = core.scan_project(str(tmp_path), use_tools=False, include_imports=False)
    evil = next(p for p in res["packages"] if p["package"] == "evil-dep")
    assert evil["direct"] is False and evil["vulns"][0]["type"] == "malware"
    lodash = sorted(p["version"] for p in res["packages"] if p["package"] == "lodash")
    assert lodash == ["4.17.15", "4.17.21"]        # deux versions du même paquet, analysées séparément
    assert res["direct_count"] == 1


# ------------------------------------------------ faux positifs vus sur NodeGoat

def test_no_malware_false_positive_on_vulnerability_wording():
    assert not sources.is_malware({"id": "GHSA-67hx-6x53-jw92", "summary":
        "Babel vulnerable to arbitrary code execution when compiling specifically crafted malicious code"})
    assert sources.is_malware({"id": "GHSA-9x64-5r7x-2q53", "summary": "Malicious Package in flatmap-stream"})


def test_commondir_is_not_a_typosquat_of_commander():
    from agentguard_scanner import typosquat as ts
    assert ts.check("commondir", NPM) is None


def test_established_package_typosquat_downgraded(monkeypatch, tmp_path):
    from datetime import datetime, timezone
    monkeypatch.setattr(core, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(core, "OFFLINE", False)
    monkeypatch.setattr(sources, "fetch_registry", lambda *a, **k: sources.RegistryInfo(
        True, "1.4.8", None, datetime(2011, 3, 1, tzinfo=timezone.utc), 30))
    monkeypatch.setattr(sources, "query_osv", lambda *a, **k: [])
    monkeypatch.setattr(sources, "query_osv_ids", lambda *a, **k: [])
    v = next(v for v in core.scan_package(PackageRef("node-uuid", None, NPM))["vulns"] if v["type"] == "typosquat")
    assert v["severity"] == "LOW" and "légitime" in v["summary"]


def test_transitive_typosquat_rules():
    assert core.typosquat_for_transitive(PackageRef("node-uuid", "1.4.8", NPM)) is None     # préfixe : ignoré
    assert core.typosquat_for_transitive(PackageRef("lodahs", "1.0.0", NPM))["severity"] == "MEDIUM"
