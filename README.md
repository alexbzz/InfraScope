# InfraScope

Cartographie d'infrastructures réseau, analyse de sécurité déterministe et simulation
de chemins d'attaque **dans un modèle** (aucune action sur un réseau réel).

État (v0.5, phases 1 à 6) :
- éditeur de topologie (10 types d'équipements, liens, propriétés selon le type, interfaces) ;
- import Cisco Packet Tracer `.pkt` 4.1 à 9.0 (les activités `.pka` sont refusées) (aperçu, signalements, corrections) ;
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

À choisir avant toute publication. Point à vérifier au préalable : le module d'import `.pkt`
déchiffre un format Cisco (voir docs/PKT_FEASIBILITY.md, risques juridiques) ; il est isolé
dans `backend/src/infrascope/importers/pkt/` pour pouvoir être retiré ou désactivé.
