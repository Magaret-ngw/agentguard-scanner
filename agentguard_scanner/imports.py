"""Analyse des imports du code source : protéger aussi l'utilisateur « lambda ».

Trivy, Syft, Dependabot ou npm audit ne voient que les dépendances
**déclarées** (requirements.txt, package.json, lockfile). Or quelqu'un qui
« fait juste un peu de code » avec une IA n'a souvent aucun de ces fichiers :
il a un script ``app.py`` ou un notebook avec ``!pip install ...``.

Ce module lit directement le code :

* Python (``.py``) : ``import x`` / ``from x import y`` via l'arbre syntaxique (AST),
* Notebooks (``.ipynb``) : imports + commandes ``!pip install`` / ``%pip install``,
* JavaScript / TypeScript : ``require('x')``, ``import ... from 'x'``, ``import('x')``,
* scripts shell / Dockerfile / README : lignes ``pip install`` / ``npm install``.

Il en déduit les paquets réellement utilisés, signale ceux qui ne sont pas
déclarés (« dépendances fantômes ») et les fait analyser comme les autres.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .parser import NPM, PYPI, PackageRef, parse_install_command

# Nom d'import Python -> nom du paquet sur PyPI, quand ils diffèrent
IMPORT_TO_PYPI = {
    "cv2": "opencv-python", "sklearn": "scikit-learn", "skimage": "scikit-image",
    "PIL": "pillow", "yaml": "pyyaml", "bs4": "beautifulsoup4", "dateutil": "python-dateutil",
    "dotenv": "python-dotenv", "jwt": "pyjwt", "Crypto": "pycryptodome", "OpenSSL": "pyopenssl",
    "serial": "pyserial", "usb": "pyusb", "magic": "python-magic", "docx": "python-docx",
    "pptx": "python-pptx", "fitz": "pymupdf", "MySQLdb": "mysqlclient", "psycopg2": "psycopg2-binary",
    "google.protobuf": "protobuf", "attr": "attrs", "zmq": "pyzmq", "gi": "pygobject",
    "wx": "wxpython", "telegram": "python-telegram-bot", "discord": "discord.py",
    "sentence_transformers": "sentence-transformers", "multipart": "python-multipart",
    "jose": "python-jose", "slugify": "python-slugify", "Levenshtein": "levenshtein",
    "github": "pygithub", "git": "gitpython", "lxml": "lxml", "markdown": "markdown",
    "websocket": "websocket-client", "socketio": "python-socketio", "engineio": "python-engineio",
    "pkg_resources": "setuptools", "setuptools": "setuptools", "faiss": "faiss-cpu",
    "tensorflow_hub": "tensorflow-hub", "google.generativeai": "google-generativeai",
}

NODE_BUILTINS = {
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto",
    "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http", "http2", "https",
    "inspector", "module", "net", "os", "path", "perf_hooks", "process", "punycode", "querystring",
    "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events", "tty",
    "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib", "test", "sqlite",
}

_SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "site-packages", "dist",
              "build", ".tox", ".mypy_cache", ".pytest_cache", ".next", "coverage"}
_JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte"}
_JS_PATTERNS = [
    re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""import\s+(?:[\w*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]"""),
    re.compile(r"""import\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""export\s+[\w*{}\s,]+\s+from\s+['"]([^'"]+)['"]"""),
]
_SHELL_INSTALL = re.compile(r"(?:^|[;&|]\s*|RUN\s+|!|%)\s*((?:sudo\s+)?(?:python[\d.]*\s+-m\s+)?(?:pip[\d.]*|uv\s+pip|npm|yarn|pnpm|npx)\s+(?:install|add|i)\b[^\n#]*)", re.M)

MAX_FILES = 5000
MAX_FILE_BYTES = 2_000_000


@dataclass
class ImportUse:
    ref: PackageRef
    import_name: str
    locations: list[str] = field(default_factory=list)  # "fichier:ligne"
    how: str = "import"                                  # "import" ou "install-cmd"
    guessed: bool = False                                # nom PyPI déduit de l'import

    def to_dict(self) -> dict:
        return {"package": self.ref.name, "ecosystem": self.ref.ecosystem, "import": self.import_name,
                "how": self.how, "guessed_name": self.guessed, "locations": self.locations[:10]}


def _iter_files(root: Path) -> Iterator[Path]:
    count = 0
    for p in root.rglob("*"):
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
            count += 1
            if count > MAX_FILES:
                return
            yield p


def _local_python_modules(root: Path) -> set[str]:
    """Modules du projet lui-même (à ne pas confondre avec des paquets PyPI)."""
    local = set()
    for p in root.rglob("*.py"):
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        local.add(p.stem)
        for parent in p.relative_to(root).parents:
            if str(parent) != ".":
                local.add(parent.parts[0])
    return local


def python_imports_from_source(source: str) -> list[tuple[str, int]]:
    """[(module_racine, ligne)] pour un code Python. Tolère le code invalide."""
    out = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # code partiel (notebook, copier-coller) : repli sur une regex
        for n, line in enumerate(source.splitlines(), 1):
            m = re.match(r"\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", line)
            if m:
                out.append(((m.group(1) or m.group(2)), n))
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.append((alias.name, node.lineno))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.append((node.module, node.lineno))
    return out


def pypi_name_for_import(module: str) -> tuple[Optional[str], bool]:
    """Retourne (nom_pypi, deviné) ou (None, False) pour la bibliothèque standard."""
    top = module.split(".")[0]
    if top in sys.stdlib_module_names or top == "__future__":
        return None, False
    for key in (".".join(module.split(".")[:2]), top):
        if key in IMPORT_TO_PYPI:
            return IMPORT_TO_PYPI[key], False
    return top.replace("_", "-").lower(), True


def npm_name_for_specifier(spec: str) -> Optional[str]:
    if spec.startswith((".", "/", "~", "#")) or spec.startswith("node:") or "://" in spec:
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
    if name in NODE_BUILTINS or name.startswith(("@/", "$")):
        return None
    return name.lower()


def scan_imports(root_path: str) -> list[ImportUse]:
    root = Path(root_path)
    local = _local_python_modules(root)
    uses: dict[tuple, ImportUse] = {}

    def add(ref: PackageRef, import_name: str, loc: str, how: str, guessed: bool) -> None:
        key = (ref.ecosystem, ref.name.lower())
        use = uses.setdefault(key, ImportUse(ref, import_name, [], how, guessed))
        if how == "install-cmd":
            use.how, use.guessed = "install-cmd", False  # nom explicite : plus fiable
            if ref.version and not use.ref.version:
                use.ref = ref
        use.locations.append(loc)

    for f in _iter_files(root):
        rel = str(f.relative_to(root))
        suffix = f.suffix.lower()
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        code_cells: list[tuple[str, str]] = []
        if suffix == ".py":
            code_cells.append((text, rel))
        elif suffix == ".ipynb":
            try:
                nb = json.loads(text)
                for i, cell in enumerate(nb.get("cells", [])):
                    if cell.get("cell_type") == "code":
                        src = "".join(cell.get("source", []))
                        magic = "\n".join(l for l in src.splitlines() if l.lstrip().startswith(("!", "%")))
                        for m in _SHELL_INSTALL.finditer(magic):
                            for ref in parse_install_command(m.group(1)):
                                add(ref, ref.name, f"{rel}#cellule{i + 1}", "install-cmd", False)
                        clean = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith(("!", "%")))
                        code_cells.append((clean, f"{rel}#cellule{i + 1}"))
            except ValueError:
                pass

        for source, where in code_cells:
            for module, line in python_imports_from_source(source):
                if module.split(".")[0] in local:
                    continue
                name, guessed = pypi_name_for_import(module)
                if name:
                    add(PackageRef(name, None, PYPI), module.split(".")[0], f"{where}:{line}", "import", guessed)

        if suffix in _JS_EXT:
            for n, line in enumerate(text.splitlines(), 1):
                for pat in _JS_PATTERNS:
                    for m in pat.finditer(line):
                        name = npm_name_for_specifier(m.group(1))
                        if name:
                            add(PackageRef(name, None, NPM), m.group(1), f"{rel}:{n}", "import", False)

        if suffix in (".sh", ".bash", ".md", ".txt", ".yml", ".yaml") or f.name.startswith("Dockerfile"):
            if suffix == ".txt" and f.name.startswith(("requirements", "constraints")):
                continue
            for m in _SHELL_INSTALL.finditer(text):
                line = text[: m.start()].count("\n") + 1
                for ref in parse_install_command(m.group(1)):
                    add(ref, ref.name, f"{rel}:{line}", "install-cmd", False)
    return list(uses.values())
