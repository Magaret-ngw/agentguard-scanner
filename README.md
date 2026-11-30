# AgentGuard · moteur d'analyse des dépendances (bloc Scanner – Magaret) · v0.3.0

Un moteur qui analyse un projet logiciel, ou une simple commande `pip install` / `npm install`
**avant** qu'elle s'exécute, et retourne **ses dépendances (SBOM) et leurs vulnérabilités**, ainsi
que les attaques de la chaîne d'approvisionnement que les scanners classiques ne voient pas.

```
                 ┌──────────────────────── moteur AgentGuard ────────────────────────┐
 commande  ──►   │ parseur ─► Syft (SBOM CycloneDX) ─► Trivy (CVE)                   │
 projet    ──►   │            OSV.dev (malwares, avis « MAL- », GHSA malware)        │ ─► JSON commun ─► Scoring (Donia)
 code seul ──►   │            typosquatting · slopsquatting · dependency confusion   │                    ─► Décision (Axel)
                 │            réputation registre · imports non déclarés             │
                 └───────────── gouvernance : authentification, rôles, audit ─────────┘
 sorties : JSON · SBOM CycloneDX · SARIF (GitHub Security) · Markdown (PR) · API REST
```

## Missions de la note de cadrage → ce qui est livré

| Mission | Réalisation |
|---|---|
| Mécanisme d'analyse des dépendances | `scan_command` (commande avant installation, < 2 s) et `scan_project` (projet complet) ; pip, pip3, `python -m pip`, uv, poetry, pipenv, npm, yarn, pnpm, bun, npx ; `requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json` |
| Intégrer Trivy | `tools.py` : `trivy sbom` sur le SBOM de Syft (projet), `trivy fs` (commande), mode **client/serveur** pour la rapidité, base mise à jour hors analyse ; validé sur un PC Windows |
| Utiliser Syft pour le SBOM | SBOM **CycloneDX** de chaque analyse (`sbom.cdx.json`), avec le fichier d'origine de chaque composant ; c'est le SBOM que Trivy analyse (une seule source de vérité) |
| Identifier les versions vulnérables | version installée réelle (résolue si non précisée), CVE/GHSA, score CVSS v3 calculé, **versions corrigées** (`fixed_in`), fusion des doublons Trivy/OSV (`detected_by`) |
| Dependency confusion et typosquatting | `confusion.py` : `--extra-index-url` (CVE-2018-20225), `pip.conf`, `.npmrc`, paquet interne présent sur le dépôt public, nom interne non réservé · `typosquat.py` : 6 transformations sur les 5 000 paquets les plus téléchargés par écosystème, **suggestion du bon nom** · étude mesurée sur données réelles : `benchmarks/` |
| Format commun pour le scoring | `schema/package-result.schema.json` (JSON Schema validé par les tests) + infos de réputation (`registry.age_days`, `release_count`, scripts d'installation) |
| CI/CD à chaque push | `action.yml` (GitHub Action réutilisable) + `.github/workflows/agentguard.yml` : toutes les branches, PR, hebdomadaire ; SARIF dans l'onglet Security, résumé Markdown, SBOM archivé, échec selon un seuil ; tests Linux et Windows, image Docker et déploiement Kubernetes (cluster kind) vérifiés à chaque push |

**En plus :**

* **Utilisateur « lambda » protégé** (`imports.py`) : même sans `requirements.txt`, le moteur lit le code
  (`import`, `require`, notebooks `!pip install`, scripts shell, Dockerfile, README) et analyse ces
  dépendances aussi. Il signale celles qui ne sont déclarées nulle part, qu'aucun autre outil ne voit.
* **Authentification et hiérarchie de validation** (`governance.py`, `api.py`) : comptes avec mot de
  passe scrypt, **double facteur TOTP** pour le RSSI et l'admin, verrouillage après 5 échecs, jetons
  de service pour l'agent IA et la CI. Plus le risque est élevé, plus le rôle qui peut valider est
  haut. L'agent ne peut jamais valider, on ne valide jamais sa propre demande, et un **malware n'est
  jamais autorisable, même par un admin**. Chaque validation porte sur le paquet et la version exacts,
  avec une expiration. Le **journal d'audit est chaîné** (SHA-256) : toute falsification est détectée.
* **Conteneurisation** : `Dockerfile` (Trivy et Syft épinglés et vérifiés, non-root, système de
  fichiers en lecture seule), `docker-compose.yml` (API + serveur Trivy + mise à jour de la base),
  `deploy/k8s/` (Kustomize, Pod Security « restricted », NetworkPolicy, CronJob de mise à jour, Ingress TLS).

## Ce qui est détecté (testé sur données réelles)

| Cas | Résultat |
|---|---|
| `pip install reqeusts` (faute de frappe / nom halluciné) | 🟠 typosquatting → « requests » + 🟠 paquet inexistant (slopsquatting) |
| `npm install axios@1.14.1` (attaque de mars 2026) | 🔴 **MAL-2026-2307** malware + version retirée |
| `npm install axios` (version à jour) | ✅ rien : pas de faux positif sur les versions saines |
| `pip install ctx`, `npm i crossenv flatmap-stream` | 🔴 malwares connus |
| `pip install --extra-index-url https://pkgs.acme/simple acme-billing` | 🟠 configuration de dependency confusion (CVE-2018-20225) |
| `jinja2==2.10`, `lodash@4.17.15`, `pyyaml==5.3`… | CVE / GHSA avec versions corrigées |
| `app.py` contenant `import cv2, yaml, reqeusts` sans requirements | `opencv-python`, `pyyaml` analysés, `reqeusts` signalé, tous marqués « non déclarés » |

Temps mesurés (mode commande, sans cache, OSV + registres) : 0,4 à 0,9 s. Avec un résultat en cache : environ 1 ms.

### Typosquatting : mesure sur données réelles

```bash
python benchmarks/benchmark_typosquat.py      # écrit benchmarks/RESULTATS.md (≈ 1 min, réseau pour les sections 4-5)
python scripts/maj_listes_populaires.py       # met à jour les 5 000 paquets protégés par écosystème (chaque mois)
```

Liste protégée : les 5 000 paquets les plus téléchargés par écosystème + ~270 cibles historiques ;
6 transformations testées (faute de frappe, séparateur, homoglyphe dont `I`/`l`, mots inversés,
préfixe/suffixe d'écosystème) ; index par suppressions symétriques (0,3 s de construction, ~15 µs par nom).

| Jeu de données réel | Résultat |
|---|---|
| 53 typosquats documentés (npm 2017, PyPI 2017 et 2019, colourama, lodahs) | 19 repérés par le nom seul, soit **tous ceux dont la cible est protégée** ; 52/53 bloqués avec registre + OSV |
| 209 839 malwares PyPI et npm signalés à OpenSSF en 2025-2026 | 4,1 % (PyPI) et 0,3 % (npm) imitent un nom protégé : le nom n'est qu'un signal parmi d'autres |
| 4 000 paquets légitimes (rangs 5 001-7 000) | 3,4 % signalés par le nom, ramenés à ≈ 0,4 % d'alertes élevées par la règle de réputation |

Réglages : `AGENTGUARD_POPULAR_SIZE` (5000 par défaut), `AGENTGUARD_TYPO_D2_MIN_LEN` (2 fautes
pour les noms longs : désactivé, mesuré à +60 % de faux positifs pour 1 détection de plus).

## Installation

### Poste de développement
```bash
pip install ".[server]"                # Python 3.11+ ; le moteur seul n'a aucune dépendance
bash scripts/install-tools.sh          # Trivy 0.71.0 + Syft 1.57.1, empreintes vérifiées
trivy image --download-db-only         # base de vulnérabilités (une fois par jour)
```

### Windows + VS Code (PowerShell)
```powershell
py -3 -m venv .venv                          # dernière version 3.x installée (3.11 minimum)
.venv\Scripts\Activate.ps1                   # si refusé : Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
python -m pip install -e ".[dev,server]"
powershell -ExecutionPolicy Bypass -File scripts\install-tools.ps1   # Trivy + Syft, puis rouvrir le terminal
trivy fs --scanners vuln demo\projet-vulnerable                      # 1er lancement : télécharge la base Trivy
pytest -q
agentguard "pip install reqeusts" --pretty
python scripts\test_reel.py                  # essai réel : NodeGoat + PyGoat + 10 attaques rejouées → essais-reels\SYNTHESE.md
python benchmarks\benchmark_typosquat.py     # mesure détection / faux positifs → benchmarks\RESULTATS.md
```
VS Code : `.vscode/launch.json` propose trois lancements (commande, projet de démo, API) et l'onglet
Tests lance pytest. Si un accent ou un emoji provoque une erreur d'encodage : `$env:PYTHONUTF8 = "1"`.

Démonstration du circuit de validation (API lancée) :
```powershell
python scripts\demo_api.py --password "<mot de passe admin>" --totp-secret <secret du lien otpauth affiché au démarrage>
```

### Autres machines : Docker
```bash
cp .env.example .env                   # choisir le mot de passe admin
docker compose up -d --build           # API + serveur Trivy (+ téléchargement de la base)
docker compose logs api                # lien TOTP de l'admin (affiché une seule fois)
open http://localhost:8000/docs        # documentation interactive de l'API
docker compose run --rm -v "$PWD/projet:/work:ro" cli agentguard --project /work --pretty
```

### Serveur d'équipe : Kubernetes
```bash
docker build -t ghcr.io/VOTRE-ORGA/agentguard:0.3.0 . && docker push ghcr.io/VOTRE-ORGA/agentguard:0.3.0
kubectl create namespace agentguard
kubectl -n agentguard create secret generic agentguard-admin \
  --from-literal=AGENTGUARD_ADMIN_USER=admin --from-literal=AGENTGUARD_ADMIN_PASSWORD='…'
kubectl apply -k deploy/k8s
```

## Utilisation

```bash
agentguard "pip install reqeusts" --pretty                       # avant installation
agentguard --project ./mon-projet --pretty                       # projet complet
agentguard --project . --out rapport/ --fail-on HIGH             # CI : report.json, sbom.cdx.json, report.sarif, summary.md
echo '{"tool_input":{"command":"npm i lodahs"}}' | agentguard --hook   # entrée d'un hook Claude Code
```

Dans un autre dépôt GitHub :
```yaml
- uses: VOTRE-ORGA/agentguard@<SHA>      # épingler par SHA (leçon de trivy-action, mars 2026)
  with: {path: ".", fail-on: HIGH}
```

### Gouvernance (API)

| Rôle | Peut… |
|---|---|
| `agent` (jeton de service) | analyser, demander une validation ; **jamais** valider |
| `developer` | importer un projet, valider un risque MOYEN |
| `lead` | valider un risque ÉLEVÉ |
| `security_officer` (TOTP obligatoire) | valider un risque CRITIQUE (hors malware), gérer les listes autoriser/interdire, lire et vérifier l'audit |
| `admin` (TOTP obligatoire) | tout ce qui précède, plus gérer les comptes et les jetons |

Principaux points d'accès : `POST /auth/login`, `POST /scan/command`, `POST /scan/project` (zip),
`GET /requests`, `POST /requests/{id}/approve`, `POST /policy/rules`, `GET /audit/verify`.
La politique (paquets internes, seuils) se règle dans `config/agentguard-policy.json`.

## Format commun

Chaque paquet respecte `schema/package-result.schema.json` :

```json
{"package": "reqeusts", "ecosystem": "PyPI", "version": null, "resolved_version": null,
 "declared": false, "registry": {"exists": false},
 "vulns": [{"id": "AG-TYPOSQUAT", "type": "typosquat", "severity": "HIGH",
            "summary": "Nom suspect : ressemble à « requests »…", "suggestion": "requests",
            "source": "agentguard", "detected_by": ["agentguard"], "fixed_in": []}],
 "governance": {"status": "approval_required", "required_role": "lead"}}
```
Donia y ajoute `score` (0-100) et `level` ; Axel y ajoute `decision` (`allow` / `ask` / `deny`).
Si `level` est présent, la gouvernance l'utilise à la place de la gravité brute.

## Tests

```bash
pip install -e ".[dev]" && pytest -q     # 97 tests, hors-ligne
```
Ils couvrent : parseur, typosquatting, CVSS, OSV, appels réels de sous-processus Trivy/Syft (via de
faux exécutables), mode client/serveur, fusion Trivy+OSV, dependency confusion, imports (Python,
notebooks, JS/TS, shell, Dockerfile), SARIF/Markdown/seuils, authentification (scrypt, vecteur
officiel TOTP RFC 6238, verrouillage), hiérarchie de validation, séparation des tâches, audit
falsifié, API (zip-slip compris) et conformité au JSON Schema.

## Limites connues (à dire honnêtement)

* Testé sous Linux ; sous Windows, les 3 tests à faux exécutables `trivy`/`syft` sont ignorés (les vrais outils servent de test).
* Trivy et Syft ont été validés sur un vrai PC Windows (analyse d'un projet en 2,0 à 2,8 s), pas dans
  l'environnement de développement cloud (installation bloquée) : leurs tests unitaires y utilisent des
  sorties au format réel. L'image Docker et le déploiement Kubernetes sont construits et testés par la CI
  (`.github/workflows/agentguard.yml`, cluster kind) à chaque push.
* Les versions de Trivy et Syft épinglées doivent être revérifiées avant chaque montée de version ;
  pour une vraie mise en production, figer `TRIVY_SHA256` / `SYFT_SHA256` (`scripts/pin-tools.sh`)
  et épingler les GitHub Actions par SHA.
* Le code des paquets n'est pas encore analysé (comportement, obfuscation, scripts `postinstall`) :
  c'est la force de Socket et GuardDog, prévue dans la partie intégrité/provenance du projet.
* Typosquatting : une seule faute tolérée, noms de moins de 4 caractères ignorés, et seulement
  PyPI et npm (Maven, Go, Cargo : vulnérabilités via Trivy, pas de contrôle du nom). Les listes
  de popularité se périment : `scripts/maj_listes_populaires.py` chaque mois.
* Gouvernance sur SQLite (une instance) : passer à PostgreSQL pour plusieurs réplicas.
