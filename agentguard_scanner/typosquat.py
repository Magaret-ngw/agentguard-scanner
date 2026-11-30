"""Détection de typosquatting : ``reqeusts`` au lieu de ``requests``.

Un agent IA peut se tromper d'une lettre (ou « halluciner » un nom de paquet).
Les attaquants publient justement des paquets malveillants sous ces noms.
Trivy ne voit rien dans ce cas (aucune CVE sur un paquet inconnu) : c'est
pourquoi ce contrôle est fait en plus.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

from .parser import NPM, PYPI

# Paquets parmi les plus téléchargés (liste volontairement courte pour la beta,
# à remplacer plus tard par un top-5000 téléchargé depuis PyPI/npm).
POPULAR = {
    PYPI: """
    requests urllib3 boto3 botocore setuptools certifi charset-normalizer idna
    typing-extensions python-dateutil s3transfer packaging six numpy pyyaml pip
    cryptography wheel attrs pydantic pydantic-core cffi pycparser jmespath
    protobuf rsa pyasn1 platformdirs importlib-metadata zipp markupsafe jinja2
    click pandas pytz filelock colorama tomli pluggy pytest virtualenv wrapt
    google-api-core googleapis-common-protos grpcio aiohttp yarl multidict
    frozenlist aiosignal async-timeout pyjwt oauthlib requests-oauthlib
    sqlalchemy greenlet werkzeug flask itsdangerous django fastapi starlette
    uvicorn httpx httpcore anyio sniffio h11 openpyxl psutil pillow lxml
    beautifulsoup4 soupsieve scipy matplotlib scikit-learn joblib threadpoolctl
    tqdm docutils pygments rich tabulate decorator websocket-client paramiko
    pynacl bcrypt redis pymysql psycopg2 psycopg2-binary pymongo tensorflow
    torch torchvision keras transformers tokenizers huggingface-hub
    safetensors regex openai anthropic langchain tiktoken streamlit plotly
    seaborn networkx sympy pyarrow xlrd docker kubernetes azure-core
    google-auth cachetools pyparsing distlib exceptiongroup iniconfig
    coverage mock black isort flake8 mypy pylint ruff pre-commit tox nose
    selenium scrapy celery kombu gunicorn marshmallow alembic mako
    python-dotenv toml ujson orjson simplejson msgpack pexpect ptyprocess
    ipython jupyter notebook ipykernel traitlets tornado pyzmq nltk spacy
    gensim opencv-python imageio shapely geopandas folium dash bokeh
    """.split(),
    NPM: """
    react react-dom lodash express axios chalk commander debug moment
    request tslib typescript webpack babel-core @babel/core vue angular
    jquery underscore async bluebird uuid yargs glob minimist semver
    mkdirp rimraf fs-extra body-parser cookie-parser cors dotenv
    mongoose mongodb mysql mysql2 pg sequelize redis socket.io ws
    next nuxt vite eslint prettier jest mocha chai sinon karma
    node-fetch cross-env colors classnames prop-types redux react-redux
    react-router react-router-dom styled-components tailwindcss postcss
    autoprefixer sass less nodemon pm2 jsonwebtoken bcrypt bcryptjs
    passport helmet morgan winston dayjs date-fns rxjs zone.js core-js
    regenerator-runtime inquirer ora figlet boxen cheerio puppeteer
    playwright electron graphql apollo-server ethers web3 crypto-js
    qs form-data mime chokidar esbuild rollup parcel ts-node zod yup
    discord.js openai langchain
    """.split(),
}

# Confusions visuelles classiques (homoglyphes)
_HOMOGLYPHS = [("rn", "m"), ("0", "o"), ("1", "l"), ("vv", "w"), ("cl", "d")]
# Préfixes / suffixes d'écosystème ajoutés au nom d'un paquet connu
# (transformations « affixes » décrites par TypoGard, Taylor et al. 2020)
_PREFIXES = ("python3-", "python-", "python", "py3-", "py-", "py", "node-", "node", "js-")
_SUFFIXES = ("-python3", "-python", "-py3", "-py", "-js", ".js", "js", "-node")


def normalize(name: str, ecosystem: str) -> str:
    name = name.lower()
    if ecosystem == PYPI:
        name = re.sub(r"[-_.]+", "-", name)  # PEP 503
    return name


def damerau_levenshtein(a: str, b: str, max_dist: int = 3) -> int:
    """Distance d'édition avec transpositions (``reqeusts`` -> ``requests`` = 1)."""
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@dataclass
class TyposquatHit:
    target: str        # le paquet populaire imité
    distance: int
    technique: str     # "faute de frappe", "homoglyphe", "séparateur", "préfixe/suffixe"


def _skeleton(name: str) -> str:
    s = name
    for a, b in _HOMOGLYPHS:
        s = s.replace(a, b)
    return s


# ------------------------------------------------- liste des paquets populaires

DATA_DIR = Path(__file__).parent / "data"
# Nombre de paquets les plus téléchargés à protéger, par écosystème (choisi par
# le banc d'essai benchmarks/benchmark_typosquat.py : meilleur compromis
# détection / faux positifs)
POPULAR_SIZE = int(os.environ.get("AGENTGUARD_POPULAR_SIZE", "5000"))
# Fautes tolérées : 1 (distance de Damerau-Levenshtein). En tolérer 2 pour les noms
# longs a été mesuré : +60 % de faux positifs pour 1 seule détection de plus, et un
# index 9 fois plus lent à construire → désactivé par défaut. Pour le réactiver :
# AGENTGUARD_TYPO_D2_MIN_LEN=10 (longueur minimale du nom protégé).
LONG_NAME = int(os.environ.get("AGENTGUARD_TYPO_D2_MIN_LEN", "1000000"))


def _data_names(ecosystem: str, size: int) -> list[str]:
    f = DATA_DIR / ("popular_pypi.txt" if ecosystem == PYPI else "popular_npm.txt")
    if size <= 0 or not f.exists():
        return []
    names = [l.strip() for l in f.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    return names[:size]


def _deletes(word: str, depth: int) -> set[str]:
    """Toutes les variantes obtenues en supprimant jusqu'à ``depth`` caractères."""
    out = {word}
    frontier = {word}
    for _ in range(depth):
        nxt = set()
        for w in frontier:
            for i in range(len(w)):
                nxt.add(w[:i] + w[i + 1:])
        out |= nxt
        frontier = nxt
    return out


@dataclass
class _Index:
    popular: frozenset
    rank: dict          # nom -> rang de popularité (0 = le plus téléchargé)
    flat: dict          # nom sans séparateurs -> nom
    skeleton: dict      # nom après homoglyphes -> nom
    words: dict         # mots triés ("dateutil-python") -> nom
    deletes: dict       # variante par suppression -> {noms}


def _words_key(name: str) -> Optional[str]:
    parts = [w for w in re.split(r"[-_.]", name) if w]
    return "-".join(sorted(parts)) if len(parts) >= 2 else None


@lru_cache(maxsize=8)
def _index(ecosystem: str, size: int) -> _Index:
    ordered: list[str] = []
    for n in _data_names(ecosystem, size) + list(POPULAR.get(ecosystem, [])):
        n = normalize(n, ecosystem)
        if n not in ordered:
            ordered.append(n)
    rank = {n: i for i, n in enumerate(ordered)}
    flat: dict = {}
    skel: dict = {}
    words: dict = {}
    dels: dict = {}
    for n in ordered:
        flat.setdefault(re.sub(r"[-_.]", "", n), n)
        skel.setdefault(_skeleton(n), n)
        k = _words_key(n)
        if k:
            words.setdefault(k, n)
        if len(n) >= 4:
            for v in _deletes(n, 2 if len(n) >= LONG_NAME else 1):
                dels.setdefault(v, set()).add(n)
    return _Index(frozenset(ordered), rank, flat, skel, words, dels)


def check(name: str, ecosystem: str, size: Optional[int] = None) -> Optional[TyposquatHit]:
    """Le nom imite-t-il un paquet populaire ? Recherche indexée : quelques
    microsecondes par nom, même avec des milliers de paquets protégés."""
    idx = _index(ecosystem, POPULAR_SIZE if size is None else size)
    n = normalize(name, ecosystem)
    if n in idx.popular or len(n) < 4:
        return None

    # 1) Séparateurs : "python_dateutil" vs "python-dateutil", "pythondateutil"
    p = idx.flat.get(re.sub(r"[-_.]", "", n))
    if p and p != n:
        return TyposquatHit(p, 0, "séparateur")

    # 2) Homoglyphes : "reqvests", "rnatplotlib", "c0lorama", "jeIlyfish" (I majuscule
    #    = l minuscule à l'écran ; à tester AVANT la mise en minuscules)
    p = idx.skeleton.get(_skeleton(normalize(name.strip().replace("I", "l"), ecosystem)))
    if p and p != n:
        return TyposquatHit(p, 0, "homoglyphe")

    # 3) Mots inversés : "dateutil-python" au lieu de "python-dateutil"
    k = _words_key(n)
    p = idx.words.get(k) if k else None
    if p and p != n:
        return TyposquatHit(p, 0, "mots inversés")

    # 4) Faute de frappe : candidats par suppressions symétriques, puis distance exacte
    candidates: set = set()
    for v in _deletes(n, 2 if len(n) >= LONG_NAME - 1 else 1):
        candidates |= idx.deletes.get(v, set())
    best: Optional[TyposquatHit] = None
    best_rank = 10 ** 9
    for p in candidates:
        limit = 1 if len(p) < LONG_NAME else 2  # 2 erreurs seulement pour les noms longs (moins de faux positifs)
        d = damerau_levenshtein(n, p, max_dist=limit)
        if d <= limit and (best is None or (d, idx.rank[p]) < (best.distance, best_rank)):
            best, best_rank = TyposquatHit(p, d, "faute de frappe"), idx.rank[p]
    if best:
        return best

    # 5) Préfixe/suffixe ajouté : "requests-python", "py-numpy", "noderequest", "mssql.js"
    for a in _PREFIXES:
        if n.startswith(a) and n[len(a):] in idx.popular and len(n) - len(a) >= 2:
            return TyposquatHit(n[len(a):], 0, "préfixe/suffixe")
    for a in _SUFFIXES:
        if n.endswith(a) and n[: -len(a)] in idx.popular and len(n) - len(a) >= 2:
            return TyposquatHit(n[: -len(a)], 0, "préfixe/suffixe")
    return None
