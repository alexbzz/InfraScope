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

## Pourquoi InfraScope ?

Auditer un réseau commence souvent par une question simple : *qu'est-ce qui peut joindre quoi,
et pourquoi ?* Y répondre demande de croiser des schémas, des règles de firewall, des ACL et
des configurations d'équipements. C'est un travail long, et on le fait rarement sans erreur.

InfraScope fait ce travail **sur un modèle du réseau**, jamais sur le réseau lui-même. Vous
dessinez votre infrastructure ou vous importez un fichier Cisco Packet Tracer. InfraScope
analyse ensuite les configurations, simule les flux et cherche les enchaînements d'accès
qu'un attaquant pourrait exploiter. Aucun paquet n'est envoyé, aucun équipement n'est contacté
et rien ne quitte votre machine.

Le point essentiel : **tout résultat est expliqué**. Chaque constat cite la ligne de
configuration ou la règle qui le justifie, indique d'où vient la donnée (saisie manuelle ou
import) et avec quelle confiance, puis donne une recommandation et les limites du
raisonnement. Les résultats sont déterministes : même modèle, mêmes résultats. Quand une
donnée manque, InfraScope le dit au lieu de deviner.

## Fonctionnalités

**Cartographier**
- Éditeur visuel : 10 types d'équipements (routeur, switch, firewall, serveur, poste, base de
  données, point d'accès Wi-Fi, cloud, Internet, zone/DMZ), liens, interfaces et adresses IP.
- Propriétés adaptées à chaque type : règles de firewall, services exposés, configuration
  IOS, criticité, zone de confiance.
- Import des fichiers Cisco Packet Tracer `.pkt` (versions 4.1 à 9.0, validé sur 509 fichiers
  réels), en lecture seule, avec les secrets masqués. Tout ce qui n'a pas pu être déterminé est
  signalé et corrigeable avant la création du projet. Les activités `.pka` sont refusées.
- Import et export JSON, stockage local SQLite.

**Analyser**
- 11 règles de sécurité déterministes : mots de passe faibles, Telnet, administration à
  distance sans restriction, SNMP en écriture, ACL trop permissives ou inutilisées, règles de
  firewall masquées, services en clair, actifs sensibles exposés sans firewall, adresses en
  double, données manquantes…
- Chaque constat est classé (confirmé, configuration suspecte, risque potentiel, donnée
  manquante), avec sa gravité, ses preuves, son raisonnement et sa recommandation.
- « Montrer sur le schéma » surligne les équipements concernés.

**Simuler**
- Simulation de flux : pour une source, une cible, un protocole et un port, InfraScope déroule
  chaque chemin et indique quel contrôle décide (règle de firewall, entrée d'ACL IOS,
  interface désactivée, lignes VTY, service déclaré). Si une décision est impossible avec les
  données disponibles, le verdict est « indéterminé », jamais « autorisé ».
- Chemins d'attaque **hypothétiques** : depuis Internet ou une zone non fiable jusqu'aux actifs
  sensibles, étape par étape, avec les faiblesses qui aggravent chaque étape et la mesure qui
  la coupe. Aucune technique d'exploitation n'est décrite.
- Comparaison avant/après : modifiez une règle, puis vérifiez ce qui a changé.

**Partager**
- Rapport HTML (imprimable en PDF) et Markdown : synthèse, inventaire, constats détaillés,
  scénarios, méthode et limites. Les configurations n'y sont pas recopiées.

## Pour qui ?

- **Étudiants et formateurs réseau** (CCNA, BTS SIO, licences pro) : comprendre pourquoi un flux
  passe ou non, et repérer les mauvaises pratiques dans un TP Packet Tracer.
- **Administrateurs de petites structures** : relire une architecture avant de la déployer,
  ou documenter l'existant.
- **Auditeurs et pentesteurs** : préparer un audit sur plan, et remettre un rapport expliqué.

## Principes

- Aucun scan, aucune découverte réseau, aucune connexion à un équipement réel.
- Imports en lecture seule ; les fichiers d'origine ne sont ni modifiés ni conservés.
- Secrets masqués à l'import.
- Rien n'est inventé : chaque élément garde sa provenance et son niveau de confiance.
- Tout reste en local.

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
- Pas d'IA dans l'analyse : les résultats viennent de règles explicites et vérifiables.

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
