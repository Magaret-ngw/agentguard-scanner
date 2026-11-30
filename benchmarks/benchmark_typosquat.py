"""Banc d'essai de la détection de typosquatting (mesures réelles, reproductibles).

    python benchmarks/benchmark_typosquat.py              # tout (réseau requis pour 4 et 5)
    python benchmarks/benchmark_typosquat.py --hors-ligne # sections 1 à 3 seulement

Écrit ``benchmarks/RESULTATS.md`` et ``benchmarks/resultats.json``.

Jeux de données (dossier benchmarks/) :

* ``typosquats_connus.csv`` : 53 typosquats réels documentés, chacun avec sa
  source (npm « hacktask » 2017, PyPI SK-CSIRT 2017, jeIlyfish et
  python3-dateutil 2019, colourama, lodahs) ;
* ``ossf_malveillants_2025_2026.csv.gz`` : les noms des 209 839 paquets
  malveillants PyPI et npm signalés en 2025-2026 dans la base OpenSSF
  malicious-packages (github.com/ossf/malicious-packages, licence Apache-2.0,
  état du 2026-11-30, commit 908e574) — tous types d'attaques confondus ;
* ``legitimes_pypi.txt`` / ``legitimes_npm.txt`` : 4 000 paquets LÉGITIMES
  (rangs 5 001 à 7 000 des téléchargements), juste en dehors de la liste
  protégée : c'est le cas le plus défavorable pour les faux positifs.

Aucun paquet n'est jamais téléchargé ni installé : seuls les NOMS sont analysés
(et, en section 4-5, les métadonnées publiques des registres et d'OSV).
"""

from __future__ import annotations

import argparse
import collections
import csv
import gzip
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from agentguard_scanner import core, sources, typosquat  # noqa: E402
from agentguard_scanner.parser import NPM, PYPI, PackageRef  # noqa: E402

D2_ON = 10          # « 2 fautes tolérées pour les noms protégés de 10 caractères et plus »
D2_OFF = 10 ** 6
CONFIGS = [  # (taille de la liste protégée, règle des 2 fautes)
    (0, D2_OFF), (1000, D2_OFF), (2000, D2_OFF), (5000, D2_OFF), (5000, D2_ON),
]


def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.1f} %)" if b else "—"


def load_known() -> list[dict]:
    with open(HERE / "typosquats_connus.csv", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_legit() -> dict[str, list[str]]:
    out = {}
    for eco, f in ((PYPI, "legitimes_pypi.txt"), (NPM, "legitimes_npm.txt")):
        out[eco] = [l.strip() for l in (HERE / f).read_text(encoding="utf-8").splitlines()
                    if l.strip() and not l.startswith("#")]
    return out


def load_ossf() -> list[dict]:
    with gzip.open(HERE / "ossf_malveillants_2025_2026.csv.gz", "rt", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def configure(size: int, d2: int) -> float:
    """Applique une configuration et renvoie le temps de construction de l'index (s)."""
    typosquat.POPULAR_SIZE = size
    typosquat.LONG_NAME = d2
    typosquat._index.cache_clear()
    t0 = time.perf_counter()
    typosquat._index(PYPI, size)
    typosquat._index(NPM, size)
    return time.perf_counter() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hors-ligne", action="store_true", help="ne pas interroger les registres ni OSV")
    args = ap.parse_args()

    known, legit, ossf = load_known(), load_legit(), load_ossf()
    n_legit = sum(len(v) for v in legit.values())
    ossf_by_eco = {eco: [r for r in ossf if r["ecosysteme"] == eco] for eco in (PYPI, NPM)}
    default = (int(typosquat.POPULAR_SIZE), int(typosquat.LONG_NAME))
    metrics: dict = {"date": time.strftime("%Y-%m-%d"), "configs": []}

    md = ["# Banc d'essai – détection du typosquatting", "",
          f"Mesuré le {metrics['date']} avec AgentGuard {core.SCANNER_VERSION}. Jeux de données : "
          f"{len(known)} typosquats réels documentés · {len(ossf)} paquets malveillants OpenSSF 2025-2026 "
          f"(PyPI {len(ossf_by_eco[PYPI])}, npm {len(ossf_by_eco[NPM])}) · {n_legit} paquets légitimes "
          "(rangs 5 001-7 000). Seuls les noms sont analysés : rien n'est installé.", ""]

    # ------------------------------------------------------------ 1. configurations
    md += ["## 1. Détection par le nom seul selon la configuration", "",
           "| Liste protégée | Fautes tolérées | Typosquats connus détectés | Malwares OpenSSF PyPI imitant un paquet protégé "
           "| Malwares OpenSSF npm imitant un paquet protégé | Faux positifs sur paquets légitimes | Construction de l'index |",
           "|---|---|---|---|---|---|---|"]
    for size, d2 in CONFIGS:
        build = configure(size, d2)
        tp = sum(1 for k in known if typosquat.check(k["nom"], k["ecosysteme"]))
        cov = {eco: sum(1 for r in rows if typosquat.check(r["nom"], eco)) for eco, rows in ossf_by_eco.items()}
        fp = sum(1 for eco, names in legit.items() for n in names if typosquat.check(n, eco))
        label = "liste manuelle (~270)" if size == 0 else f"top {size} + liste manuelle"
        fautes = "1, ou 2 si nom ≥ 10 car." if d2 == D2_ON else "1"
        mark = " **(par défaut)**" if (size, d2) == default else ""
        md.append(f"| {label}{mark} | {fautes} | {pct(tp, len(known))} | {pct(cov[PYPI], len(ossf_by_eco[PYPI]))} "
                  f"| {pct(cov[NPM], len(ossf_by_eco[NPM]))} | {pct(fp, n_legit)} | {build * 1000:.0f} ms |")
        metrics["configs"].append({"taille": size, "deux_fautes": d2 == D2_ON, "connus": tp, "ossf_pypi": cov[PYPI],
                                   "ossf_npm": cov[NPM], "faux_positifs": fp, "index_ms": round(build * 1000)})
        print(f"top {size:>5} d2={'oui' if d2 == D2_ON else 'non'} : connus {tp}/{len(known)} · OSSF PyPI {cov[PYPI]} "
              f"· npm {cov[NPM]} · FP {fp}/{n_legit} · index {build * 1000:.0f} ms")

    configure(*default)
    t0 = time.perf_counter()
    for eco, names in legit.items():
        for n in names:
            typosquat.check(n, eco)
    per_check_us = (time.perf_counter() - t0) / n_legit * 1e6
    md += ["", f"Configuration par défaut : top {default[0]} par écosystème, 1 faute. Coût d'une vérification : "
           f"{per_check_us:.0f} µs (index construit une fois par processus).", ""]

    # ------------------------------------------------------------ 2. détail des typosquats connus
    md += ["## 2. Typosquats réels documentés (configuration par défaut)", "",
           "| Écosystème | Paquet malveillant | Cible (imite) | Détecté par le nom | Technique |", "|---|---|---|---|---|"]
    for k in known:
        hit = typosquat.check(k["nom"], k["ecosysteme"])
        md.append(f"| {k['ecosysteme']} | `{k['nom']}` | {k['imite']} | {'oui → ' + hit.target if hit else 'non'} "
                  f"| {hit.technique if hit else '—'} |")

    # ------------------------------------------------------------ 3. OpenSSF
    md += ["", "## 3. Paquets malveillants réels 2025-2026 (OpenSSF)", ""]
    metrics["ossf"] = {}
    for eco, rows in ossf_by_eco.items():
        idx = typosquat._index(eco, default[0])
        legit_names = [r["nom"] for r in rows if typosquat.normalize(r["nom"], eco) in idx.popular]
        hits = [(r, typosquat.check(r["nom"], eco)) for r in rows]
        hits = [(r, h) for r, h in hits if h]
        tech = collections.Counter(h.technique for _, h in hits)
        targets = collections.Counter(h.target for _, h in hits)
        by_year = collections.Counter(r["annee"] for r in rows)
        hit_year = collections.Counter(r["annee"] for r, _ in hits)
        md += [f"### {eco}", "",
               f"- {len(rows)} paquets malveillants ({', '.join(f'{y} : {c}' for y, c in sorted(by_year.items()))}).",
               f"- Imitent le nom d'un paquet protégé : **{pct(len(hits), len(rows))}** "
               f"({', '.join(f'{y} : {pct(hit_year[y], by_year[y])}' for y in sorted(by_year))}).",
               f"- Techniques : {', '.join(f'{t} {c}' for t, c in tech.most_common())}.",
               f"- Cibles les plus imitées : {', '.join(f'{t} ({c})' for t, c in targets.most_common(10))}.",
               f"- Paquets populaires eux-mêmes compromis (nom légitime, versions piégées) : {len(legit_names)}"
               + (f", par ex. {', '.join(sorted(legit_names)[:8])}" if legit_names else "") + ".", ""]
        metrics["ossf"][eco] = {"total": len(rows), "imitations": len(hits), "techniques": dict(tech),
                                "cibles": dict(targets.most_common(10)), "compromis": len(legit_names)}
        print(f"OSSF {eco} : {len(hits)}/{len(rows)} imitations, {len(legit_names)} paquets légitimes compromis")
    md += ["La grande majorité des malwares récents **n'imite aucun nom connu** (noms aléatoires, campagnes de spam, "
           "noms internes visés par la dependency confusion, noms hallucinés…) : la détection par le nom n'est qu'un "
           "signal parmi d'autres. AgentGuard le combine avec l'âge et l'historique du paquet sur le registre, "
           "l'existence du paquet (slopsquatting), la politique de noms internes (dependency confusion) et les bases "
           "de malwares (OSV, Trivy). Les paquets légitimes compromis ne sont repérables que par version, via OSV/Trivy.", ""]

    if args.hors_ligne:
        _write(md, metrics)
        return 0

    # ------------------------------------------------------------ 4. réputation
    flagged = [(eco, n) for eco, names in legit.items() for n in names if typosquat.check(n, eco)]
    random.seed(42)
    sample = random.sample(flagged, min(80, len(flagged)))

    def reputation(item):
        eco, n = item
        try:
            info = sources.fetch_registry(PackageRef(n, None, eco), timeout=20)
        except sources.SourceError:
            return item, None
        if not (info.exists and info.created and info.release_count):
            return item, False
        age = (datetime.now(timezone.utc) - info.created).days
        return item, age >= core.ESTABLISHED_DAYS and info.release_count >= core.ESTABLISHED_RELEASES

    with ThreadPoolExecutor(max_workers=8) as pool:
        rep = [r for r in pool.map(reputation, sample) if r[1] is not None]
    down = sum(1 for _, ok in rep if ok)
    still = [f"`{n}` ({eco})" for (eco, n), ok in rep if not ok]
    blocking_fp = round(len(flagged) * (1 - down / len(rep))) if rep else len(flagged)
    md += ["## 4. Faux positifs après pondération par la réputation du registre", "",
           f"Échantillon aléatoire de {len(rep)} paquets légitimes signalés par le nom (sur {len(flagged)}) :", "",
           f"- rétrogradés en alerte faible car établis (≥ 1 an et ≥ 5 versions) : **{pct(down, len(rep))}** ;",
           f"- restant en alerte élevée (demande d'approbation, pas de blocage définitif) : {', '.join(still) or 'aucun'}.",
           f"- Estimation des faux positifs « élevés » : ≈ {blocking_fp} sur {n_legit} paquets "
           f"({100 * blocking_fp / n_legit:.1f} %).", ""]
    metrics["reputation"] = {"echantillon": len(rep), "retrogrades": down, "fp_eleves_estimes": blocking_fp}
    print(f"réputation : {down}/{len(rep)} rétrogradés → FP élevés ≈ {blocking_fp}/{n_legit}")

    # ------------------------------------------------------------ 5. moteur complet
    def full(k):
        ref = PackageRef(k["nom"], None, k["ecosysteme"])
        res = core.scan_package(ref, budget_s=10, use_cache=False)
        blocking = sorted({v["type"] for v in res["vulns"] if v["severity"] in ("CRITICAL", "HIGH")})
        reg = res.get("registry") or {}
        return k, blocking, reg

    with ThreadPoolExecutor(max_workers=8) as pool:
        full_res = list(pool.map(full, known))
    blocked = [k for k, b, _ in full_res if b]
    reasons = collections.Counter(x for _, b, _ in full_res for x in b)
    md += ["## 5. Moteur complet aujourd'hui (nom + registre + OSV), sur les 53 typosquats connus", "",
           f"Bloqués ou soumis à approbation (alerte élevée ou critique) : **{pct(len(blocked), len(known))}**.", "",
           "| Signal déclencheur | Paquets |", "|---|---|"]
    md += [f"| {r} | {c} |" for r, c in reasons.most_common()]
    for k, b, reg in full_res:
        if not b:
            md.append(f"\nNon bloqué : `{k['nom']}` ({k['ecosysteme']}) — état actuel du registre : "
                      f"{json.dumps({x: reg.get(x) for x in ('exists', 'created', 'release_count') if x in reg}, ensure_ascii=False)}.")
    md += ["", "Ces paquets ayant été supprimés des registres, l'essentiel des blocages vient aujourd'hui des signaux "
           "« paquet inexistant » et des avis de malware OSV. La section 2 mesure, elle, la capacité à repérer un "
           "typosquat **inédit**, avant toute base de données.", ""]
    metrics["moteur_complet"] = {"bloques": len(blocked), "raisons": dict(reasons)}
    print(f"moteur complet : {len(blocked)}/{len(known)} bloqués")
    _write(md, metrics)
    return 0


def _write(md: list[str], metrics: dict) -> None:
    (HERE / "RESULTATS.md").write_text("\n".join(md), encoding="utf-8")
    (HERE / "resultats.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"→ {HERE / 'RESULTATS.md'}")


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    import os
    os._exit(code)
