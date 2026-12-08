# InfraScope

Cartographie d'infrastructures réseau, analyse de sécurité déterministe et simulation
de chemins d'attaque **dans un modèle** (aucune action sur un réseau réel).

![Démonstration : analyse, simulation de flux et chemins d'attaque sur une PME fictive](docs/images/demo.gif)

## Démarrage rapide

    git clone https://github.com/alexbzz/InfraScope.git
    cd InfraScope
    docker compose up --build -d

Ouvrez http://127.0.0.1:8080, puis cliquez sur « Charger la démo ».

## Aperçu

| Analyse : chaque constat cite sa preuve | Chemins d'attaque hypothétiques |
|---|---|
| ![Onglet Analyse](docs/images/analysis.png) | ![Chemins d'attaque](docs/images/attack-paths.png) |
| **Accueil** | **Rapport HTML** |
| ![Accueil](docs/images/home.png) | ![Rapport](docs/images/report.png) |

État (v0.5, phases 1 à 6) :
- éditeur de topologie (10 types d'équipements, liens, propriétés selon le type, interfaces) ;
- import Cisco Packet Tracer `.pkt` 4.1 à 9.0 (aperçu, signalements, corrections ; les activités `.pka` sont refusées) ;
- analyse de sécurité déterministe (11 règles expliquées) ;
- simulation de flux (firewall, ACL IOS, VTY, services) et scénarios d'attaque **hypothétiques** ;
- comparaison avant/après avec la version enregistrée ;
- rapport HTML (imprimable en PDF) et Markdown ; import/export JSON ; stockage local SQLite.

Projet de démonstration fictif : `examples/demo-pme.infrascope.json` (« Importer un projet JSON », ou « Charger la démo » sur l'accueil vide).

Documentation : [guide d'utilisation](docs/GUIDE.md) · [architecture](docs/ARCHITECTURE.md)
· [analyse](docs/ANALYSIS.md) · [simulation](docs/SIMULATION.md)
· [faisabilité .pkt](docs/PKT_FEASIBILITY.md) · [règles d'import .pkt](docs/PKT_IMPORT.md)
· [données conservées](docs/DATA.md) · [contribuer](CONTRIBUTING.md)

## Développement local

Prérequis : Python ≥ 3.11 et Node.js ≥ 20.

Backend (API sur http://127.0.0.1:8000, documentation interactive sur `/docs`) :

    cd backend
    python3 -m venv .venv
    .venv/bin/pip install -e '.[dev]'
    .venv/bin/uvicorn --factory infrascope.main:create_app --reload

Frontend (http://127.0.0.1:5173, relaie `/api` vers le backend) :

    cd frontend
    npm install
    npm run dev

## Tests

    cd backend && .venv/bin/pytest
    cd frontend && npm test && npm run build

Tests de bout en bout (Playwright, backend et frontend lancés sur des ports dédiés) :

    cd frontend
    CHROMIUM_PATH=/usr/bin/chromium npm run e2e

Sans Chromium système : `npx playwright install chromium`, puis `npm run e2e`.

Corpus Packet Tracer réel (optionnel, voir docs/PKT_FEASIBILITY.md §4) :

    INFRASCOPE_PKT_CORPUS=~/Work/infrascope-corpus/files .venv/bin/pytest -m corpus

## Client API typé

Après une modification de l'API :

    cd backend && .venv/bin/python -m infrascope.openapi openapi.json
    cd frontend && npm run gen:api

## Docker

    docker compose up --build

Interface sur http://127.0.0.1:8080. Les projets sont stockés dans le volume `infrascope-data`.

## Hors périmètre (volontairement)

- Aucun scan, aucune découverte ni aucune connexion à un réseau réel.
- Pas d'assistant IA : le moteur fonctionne sans, et aucune donnée ne quitte la machine.

## Prochaines versions (pistes)

- Import de configurations Cisco collées en texte (`show running-config`) et export des configurations.
- Import et export de projets GNS3.
- Génération d'une infrastructure assistée par IA, vérifiée par le moteur d'analyse.

## Licence

InfraScope est distribué sous licence **GNU Affero General Public License v3.0** (AGPL-3.0,
voir `LICENSE`). Vous pouvez l'utiliser, le modifier et le redistribuer ; toute version
modifiée, y compris proposée comme service en ligne, doit publier son code source sous la
même licence.

Le module d'import `.pkt` (`backend/src/infrascope/importers/pkt/`) reproduit l'algorithme de
[pka2xml](https://github.com/mircodz/pka2xml) (BSD-2-Clause), sans en copier le code. Il ne
sert qu'à lire vos propres fichiers, à des fins d'interopérabilité ; les activités `.pka` sont
refusées. Packet Tracer est une marque de Cisco ; InfraScope n'est ni affilié à Cisco ni
approuvé par Cisco.
