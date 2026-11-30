"""Analyse d'une commande d'installation (pip / npm / yarn / pnpm / uv / poetry).

Transforme par exemple ``pip install reqeusts==2.0 flask`` en une liste de
``PackageRef(name="reqeusts", version="2.0", ecosystem="PyPI")`` ...
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

PYPI = "PyPI"
NPM = "npm"


@dataclass(frozen=True)
class PackageRef:
    name: str
    version: Optional[str]
    ecosystem: str  # "PyPI" ou "npm" (noms d'écosystèmes OSV)

    def label(self) -> str:
        sep = "==" if self.ecosystem == PYPI else "@"
        return f"{self.name}{sep}{self.version}" if self.version else self.name


# Options pip qui consomment l'argument suivant
_PIP_OPTS_WITH_VALUE = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-c",
    "--constraint", "-t", "--target", "--prefix", "--root", "--platform",
    "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy",
    "--progress-bar", "--trusted-host", "--cache-dir", "--log", "--proxy",
    "--timeout", "--retries", "--python", "-p",
}
# Options npm/yarn/pnpm qui consomment l'argument suivant
_NPM_OPTS_WITH_VALUE = {"--registry", "--prefix", "--tag", "-w", "--workspace", "--filter", "-C", "--cwd"}

_PIP_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(==|===|>=|<=|~=|!=|>|<)\s*([^,;\s]+))?")


def _split_commands(command: str) -> list[list[str]]:
    """Découpe sur && ; || | pour gérer ``cd x && pip install y``."""
    if re.search(r"[A-Za-z]:\\", command) or "\\Scripts\\" in command:
        # chemins Windows (C:\Python312\python.exe, .venv\Scripts\pip.exe) : shlex
        # en mode POSIX supprimerait les barres obliques inverses
        command = command.replace("\\", "/")
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()
    parts, current = [], []
    for tok in tokens:
        if tok and set(tok) <= set(";&|"):
            if current:
                parts.append(current)
            current = []
        else:
            current.append(tok)
    if current:
        parts.append(current)
    return parts


def parse_pip_spec(spec: str) -> Optional[PackageRef]:
    spec = spec.strip()
    if not spec or spec.startswith(("-", ".", "/", "git+", "http://", "https://", "file:")):
        return None
    if spec.endswith((".whl", ".tar.gz", ".zip")):
        return None
    m = _PIP_SPEC.match(spec)
    if not m:
        return None
    name, _extras, op, version = m.groups()
    # On ne retient une version que si elle est exacte (== / ===)
    pinned = version if op in ("==", "===") and version and "*" not in version else None
    return PackageRef(name=name, version=pinned, ecosystem=PYPI)


def parse_npm_spec(spec: str) -> Optional[PackageRef]:
    spec = spec.strip()
    if not spec or spec.startswith(("-", ".", "/", "git+", "git:", "http://", "https://", "file:", "github:")):
        return None
    if spec.startswith("@"):  # paquet scopé : @scope/nom@version
        if "/" not in spec:
            return None
        at = spec.find("@", 1)
        name, version = (spec, None) if at == -1 else (spec[:at], spec[at + 1:])
    else:
        name, _, version = spec.partition("@")
    if "/" in name and not name.startswith("@"):  # user/repo GitHub
        return None
    version = version or None
    if version and not re.fullmatch(r"v?\d+(\.\d+){0,2}([-+][\w.]+)?", version):
        version = None  # plage (^1.2, ~1, latest...) : on résoudra la dernière version
    if version:
        version = version.lstrip("v")
    return PackageRef(name=name.lower(), version=version, ecosystem=NPM)


def _read_requirements(path: str, cwd: Optional[str]) -> list[PackageRef]:
    p = Path(path)
    if cwd and not p.is_absolute():
        p = Path(cwd) / p
    refs: list[PackageRef] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.split("#", 1)[0].strip()
            if line and not line.startswith("-"):
                ref = parse_pip_spec(line)
                if ref:
                    refs.append(ref)
    except OSError:
        pass
    return refs


def _parse_pip_args(args: list[str], cwd: Optional[str]) -> list[PackageRef]:
    refs: list[PackageRef] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-r", "--requirement") and i + 1 < len(args):
            refs.extend(_read_requirements(args[i + 1], cwd))
            i += 2
            continue
        if a.startswith("--requirement="):
            refs.extend(_read_requirements(a.split("=", 1)[1], cwd))
        elif a in _PIP_OPTS_WITH_VALUE:
            i += 2
            continue
        elif not a.startswith("-"):
            ref = parse_pip_spec(a)
            if ref:
                refs.append(ref)
        i += 1
    return refs


def _parse_npm_args(args: list[str]) -> list[PackageRef]:
    refs: list[PackageRef] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in _NPM_OPTS_WITH_VALUE:
            i += 2
            continue
        if not a.startswith("-"):
            ref = parse_npm_spec(a)
            if ref:
                refs.append(ref)
        i += 1
    return refs


def _exe_name(token: str) -> str:
    """``C:/Python312/python.exe`` -> ``python``, ``npm.cmd`` -> ``npm`` (Windows)."""
    name = re.split(r"[\\/]", token)[-1]
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", name, flags=re.IGNORECASE).lower()


def _strip_prefixes(tokens: list[str]) -> list[str]:
    """Enlève sudo, variables d'env (FOO=bar), python -m / py -m (Windows), extensions .exe."""
    out = list(tokens)
    while out and (out[0] in ("sudo", "env", "time", "exec") or re.fullmatch(r"\w+=.*", out[0])):
        out.pop(0)
    if not out:
        return out
    out[0] = _exe_name(out[0])
    # lanceur Windows : py -3.12 -m pip install ...
    if out[0] == "py" and len(out) > 1 and re.fullmatch(r"-\d[\d.]*(-\d+)?", out[1]):
        out.pop(1)
    # python -m pip / python3.11 -m pip / py -m pip
    if len(out) >= 3 and re.fullmatch(r"python[\d.]*|py", out[0]) and out[1] == "-m":
        out = out[2:]
        out[0] = _exe_name(out[0])
    return out


def parse_install_command(command: str, cwd: Optional[str] = None) -> list[PackageRef]:
    """Retourne la liste des paquets qu'une commande shell veut installer.

    Liste vide si la commande n'est pas une installation de paquet.
    """
    refs: list[PackageRef] = []
    for tokens in _split_commands(command):
        t = _strip_prefixes(tokens)
        if not t:
            continue
        tool = t[0]
        # pip / pip3 / uv pip install
        if re.fullmatch(r"pip[\d.]*", tool) and len(t) > 1 and t[1] == "install":
            refs.extend(_parse_pip_args(t[2:], cwd))
        elif tool == "uv" and len(t) > 2 and t[1] == "pip" and t[2] == "install":
            refs.extend(_parse_pip_args(t[3:], cwd))
        elif tool == "uv" and len(t) > 1 and t[1] == "add":
            refs.extend(_parse_pip_args(t[2:], cwd))
        elif tool in ("poetry", "pipenv") and len(t) > 1 and t[1] in ("add", "install"):
            refs.extend(_parse_pip_args(t[2:], cwd))
        elif tool == "npm" and len(t) > 1 and t[1] in ("install", "i", "add", "isntall", "in"):
            refs.extend(_parse_npm_args(t[2:]))
        elif tool in ("yarn", "pnpm", "bun") and len(t) > 1 and t[1] in ("add", "install", "i"):
            refs.extend(_parse_npm_args(t[2:]))
        elif tool in ("npx", "pnpx", "bunx") and len(t) > 1:
            # npx télécharge et exécute un paquet : on l'analyse aussi
            args = [a for a in t[1:] if not a.startswith("-")]
            if args:
                ref = parse_npm_spec(args[0])
                if ref:
                    refs.append(ref)
    # dédoublonnage en gardant l'ordre
    seen, unique = set(), []
    for r in refs:
        key = (r.ecosystem, r.name.lower(), r.version)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique
