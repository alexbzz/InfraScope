# Contribuer

## Principes à respecter

- Le moteur est **déterministe** et **explicable** : pas d'aléatoire, pas d'heure système
  dans les résultats (sauf horodatage du rapport), chaque conclusion cite ses données.
- **Ne jamais inventer** : une donnée absente donne « inconnu » ou « données manquantes ».
- Les simulations restent des simulations : aucun code ne doit contacter un réseau réel.
- Les imports sont en lecture seule ; les secrets sont masqués avant stockage.

## Ajouter une règle d'analyse

1. Écrire la fonction dans `backend/src/infrascope/analysis/rules/<famille>.py` : elle reçoit
   un `AnalysisContext` et produit des `Finding` (identifiant stable via `finding_id`).
2. L'ajouter à la liste `RULES` du module (elle est reprise par `analysis/engine.py`).
3. Tests dans `backend/tests/test_analysis.py` : un cas positif, un cas négatif, et le cas
   « données manquantes » si la règle en a un.
4. Lancer la règle sur le corpus si vous l'avez (voir README), vérifier un échantillon à la
   main, puis documenter la règle et ses limites dans `docs/ANALYSIS.md`.

## Ajouter un importeur

Respecter le contrat décrit dans `docs/ARCHITECTURE.md` (« Contrat des importeurs ») :
aperçu non enregistré, provenance et confiance sur chaque élément, signalements codés.
Un format n'est déclaré pris en charge qu'après validation sur des fichiers réels.

## Vérifications avant de proposer une modification

    cd backend && .venv/bin/pytest && .venv/bin/python -m pyflakes src tests
    cd frontend && npm test && npm run build && CHROMIUM_PATH=/usr/bin/chromium npm run e2e
