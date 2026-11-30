# Banc d'essai – détection du typosquatting

Mesuré le 2026-11-30 avec AgentGuard 0.3.0. Jeux de données : 53 typosquats réels documentés · 209839 paquets malveillants OpenSSF 2025-2026 (PyPI 3152, npm 206687) · 4000 paquets légitimes (rangs 5 001-7 000). Seuls les noms sont analysés : rien n'est installé.

## 1. Détection par le nom seul selon la configuration

| Liste protégée | Fautes tolérées | Typosquats connus détectés | Malwares OpenSSF PyPI imitant un paquet protégé | Malwares OpenSSF npm imitant un paquet protégé | Faux positifs sur paquets légitimes | Construction de l'index |
|---|---|---|---|---|---|---|
| liste manuelle (~270) | 1 | 14/53 (26.4 %) | 65/3152 (2.1 %) | 329/206687 (0.2 %) | 12/4000 (0.3 %) | 11 ms |
| top 1000 + liste manuelle | 1 | 14/53 (26.4 %) | 90/3152 (2.9 %) | 365/206687 (0.2 %) | 46/4000 (1.1 %) | 71 ms |
| top 2000 + liste manuelle | 1 | 16/53 (30.2 %) | 104/3152 (3.3 %) | 392/206687 (0.2 %) | 70/4000 (1.8 %) | 84 ms |
| top 5000 + liste manuelle **(par défaut)** | 1 | 19/53 (35.8 %) | 129/3152 (4.1 %) | 540/206687 (0.3 %) | 137/4000 (3.4 %) | 308 ms |
| top 5000 + liste manuelle | 1, ou 2 si nom ≥ 10 car. | 20/53 (37.7 %) | 153/3152 (4.9 %) | 617/206687 (0.3 %) | 218/4000 (5.5 %) | 2713 ms |

Configuration par défaut : top 5000 par écosystème, 1 faute. Coût d'une vérification : 15 µs (index construit une fois par processus).

## 2. Typosquats réels documentés (configuration par défaut)

| Écosystème | Paquet malveillant | Cible (imite) | Détecté par le nom | Technique |
|---|---|---|---|---|
| npm | `babelcli` | babel-cli | non | — |
| npm | `cross-env.js` | cross-env | oui → cross-env | préfixe/suffixe |
| npm | `crossenv` | cross-env | oui → cross-env | séparateur |
| npm | `d3.js` | d3 | oui → d3 | préfixe/suffixe |
| npm | `fabric-js` | fabric | non | — |
| npm | `ffmepg` | ffmpeg | non | — |
| npm | `gruntcli` | grunt-cli | non | — |
| npm | `http-proxy.js` | http-proxy | oui → http-proxy | préfixe/suffixe |
| npm | `jquery.js` | jquery | oui → jquery | préfixe/suffixe |
| npm | `mariadb` | mariasql | non | — |
| npm | `mongose` | mongoose | oui → mongoose | faute de frappe |
| npm | `mssql-node` | mssql | non | — |
| npm | `mssql.js` | mssql | non | — |
| npm | `mysqljs` | mysql | oui → mysql | préfixe/suffixe |
| npm | `node-fabric` | fabric | non | — |
| npm | `node-opencv` | opencv | non | — |
| npm | `node-opensl` | openssl | non | — |
| npm | `node-openssl` | openssl | non | — |
| npm | `node-sqlite` | sqlite | non | — |
| npm | `node-tkinter` | tkinter | non | — |
| npm | `nodecaffe` | caffe | non | — |
| npm | `nodefabric` | fabric | non | — |
| npm | `nodeffmpeg` | ffmpeg | non | — |
| npm | `nodemailer-js` | nodemailer | oui → nodemailer | préfixe/suffixe |
| npm | `nodemailer.js` | nodemailer | oui → nodemailer | préfixe/suffixe |
| npm | `nodemssql` | mssql | non | — |
| npm | `noderequest` | request | oui → request | préfixe/suffixe |
| npm | `nodesass` | node-sass | oui → sass | préfixe/suffixe |
| npm | `nodesqlite` | sqlite | non | — |
| npm | `opencv.js` | opencv | non | — |
| npm | `openssl.js` | openssl | non | — |
| npm | `proxy.js` | proxy | non | — |
| npm | `shadowsock` | shadowsocks | non | — |
| npm | `smb` | ? | non | — |
| npm | `sqlite.js` | sqlite | non | — |
| npm | `sqliter` | sqlite | non | — |
| npm | `sqlserver` | ? | non | — |
| npm | `tkinter` | ? | non | — |
| npm | `lodahs` | lodash | oui → lodash | faute de frappe |
| PyPI | `acqusition` | acquisition | non | — |
| PyPI | `apidev-coop` | apidev-coop_cms | non | — |
| PyPI | `bzip` | bz2file | non | — |
| PyPI | `crypt` | crypto | oui → bcrypt | faute de frappe |
| PyPI | `django-server` | django-server-guardian-api | non | — |
| PyPI | `pwd` | pwdhash | non | — |
| PyPI | `setup-tools` | setuptools | oui → setuptools | séparateur |
| PyPI | `telnet` | telnetsrvlib | non | — |
| PyPI | `urlib3` | urllib3 | oui → urllib3 | faute de frappe |
| PyPI | `urllib` | urllib3 | oui → urllib3 | faute de frappe |
| PyPI | `xml` | ? | non | — |
| PyPI | `jeIlyfish` | jellyfish | oui → jellyfish | homoglyphe |
| PyPI | `python3-dateutil` | python-dateutil | oui → python-dateutil | faute de frappe |
| PyPI | `colourama` | colorama | oui → colorama | faute de frappe |

## 3. Paquets malveillants réels 2025-2026 (OpenSSF)

### PyPI

- 3152 paquets malveillants (2025 : 1419, 2026 : 1733).
- Imitent le nom d'un paquet protégé : **129/3152 (4.1 %)** (2025 : 72/1419 (5.1 %), 2026 : 57/1733 (3.3 %)).
- Techniques : faute de frappe 114, préfixe/suffixe 9, mots inversés 4, séparateur 2.
- Cibles les plus imitées : requests (10), certifi (9), flask (8), semver (6), aiohttp (5), crypto (4), matplotlib (3), numpy (3), python-dateutil (3), eth-account (2).
- Paquets populaires eux-mêmes compromis (nom légitime, versions piégées) : 6, par ex. elementary-data, lightning, litellm, mistralai, num2words, telnyx.

### npm

- 206687 paquets malveillants (2025 : 191304, 2026 : 15383).
- Imitent le nom d'un paquet protégé : **540/206687 (0.3 %)** (2025 : 472/191304 (0.2 %), 2026 : 68/15383 (0.4 %)).
- Techniques : faute de frappe 462, préfixe/suffixe 62, séparateur 8, mots inversés 7, homoglyphe 1.
- Cibles les plus imitées : electron (146), buffer-xor (46), js-sha3 (26), request (20), lodash (15), @angular/core (13), commander (12), async (11), chalk (11), express (10).
- Paquets populaires eux-mêmes compromis (nom légitime, versions piégées) : 57, par ex. @cacheable/memory, @cacheable/utils, @keyv/bigmap, @nx/devkit, @nx/eslint, @nx/js, @nx/workspace, @pkgr/core.

La grande majorité des malwares récents **n'imite aucun nom connu** (noms aléatoires, campagnes de spam, noms internes visés par la dependency confusion, noms hallucinés…) : la détection par le nom n'est qu'un signal parmi d'autres. AgentGuard le combine avec l'âge et l'historique du paquet sur le registre, l'existence du paquet (slopsquatting), la politique de noms internes (dependency confusion) et les bases de malwares (OSV, Trivy). Les paquets légitimes compromis ne sont repérables que par version, via OSV/Trivy.

## 4. Faux positifs après pondération par la réputation du registre

Échantillon aléatoire de 80 paquets légitimes signalés par le nom (sur 137) :

- rétrogradés en alerte faible car établis (≥ 1 an et ≥ 5 versions) : **70/80 (87.5 %)** ;
- restant en alerte élevée (demande d'approbation, pas de blocage définitif) : `nvidia-ml-py3` (PyPI), `uhyphen` (npm), `uroman` (PyPI), `names` (PyPI), `arnparse` (PyPI), `python3-logstash` (PyPI), `compare-version` (npm), `binary` (PyPI), `args` (PyPI), `vmodal` (PyPI).
- Estimation des faux positifs « élevés » : ≈ 17 sur 4000 paquets (0.4 %).

## 5. Moteur complet aujourd'hui (nom + registre + OSV), sur les 53 typosquats connus

Bloqués ou soumis à approbation (alerte élevée ou critique) : **52/53 (98.1 %)**.

| Signal déclencheur | Paquets |
|---|---|
| malware | 38 |
| typosquat | 19 |
| unknown_package | 14 |

Non bloqué : `mariadb` (npm) — état actuel du registre : {"exists": true, "release_count": 62}.

Ces paquets ayant été supprimés des registres, l'essentiel des blocages vient aujourd'hui des signaux « paquet inexistant » et des avis de malware OSV. La section 2 mesure, elle, la capacité à repérer un typosquat **inédit**, avant toute base de données.
