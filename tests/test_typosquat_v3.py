"""Détection de typosquatting v0.3 : listes top 5000, index, nouvelles techniques."""

import time

from agentguard_scanner import typosquat
from agentguard_scanner.parser import NPM, PYPI


def test_listes_populaires_chargees():
    idx = typosquat._index(PYPI, typosquat.POPULAR_SIZE)
    assert {"boto3", "requests", "jellyfish"} <= idx.popular
    assert len(idx.popular) >= 5000
    assert "electron" in typosquat._index(NPM, typosquat.POPULAR_SIZE).popular


def test_homoglyphe_i_majuscule():
    hit = typosquat.check("jeIlyfish", PYPI)          # attaque réelle de 2019
    assert hit and hit.target == "jellyfish" and hit.technique == "homoglyphe"


def test_mots_inverses():
    hit = typosquat.check("dateutil-python", PYPI)
    assert hit and hit.target == "python-dateutil" and hit.technique == "mots inversés"


def test_prefixe_colle():
    hit = typosquat.check("noderequest", NPM)          # npm « hacktask » 2017
    assert hit and hit.target == "request" and hit.technique == "préfixe/suffixe"


def test_faute_de_frappe_sur_paquet_du_top():
    hit = typosquat.check("electorn", NPM)
    assert hit and hit.target == "electron"


def test_paquets_legitimes_non_signales():
    for name, eco in [("requests", PYPI), ("numpy", PYPI), ("pytest", PYPI), ("python-dateutil", PYPI),
                      ("express", NPM), ("react", NPM), ("nodemon", NPM), ("@babel/core", NPM), ("lodash", NPM)]:
        assert typosquat.check(name, eco) is None, name


def test_rapidite():
    typosquat._index.cache_clear()
    t0 = time.perf_counter()
    typosquat._index(NPM, typosquat.POPULAR_SIZE)
    typosquat._index(PYPI, typosquat.POPULAR_SIZE)
    assert time.perf_counter() - t0 < 5          # ~0,3 s mesuré ; marge pour la CI
    t0 = time.perf_counter()
    for _ in range(200):
        typosquat.check("reqeusts", PYPI)
        typosquat.check("lodahs", NPM)
    assert (time.perf_counter() - t0) / 400 < 0.005
