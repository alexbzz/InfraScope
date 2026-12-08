# Guide d'utilisation

InfraScope travaille sur un **modèle** de réseau : rien n'est jamais envoyé sur un réseau réel.

## 1. Créer ou importer un projet

Depuis la liste des projets :

- **Nouveau projet** : un canvas vide.
- **Importer depuis Packet Tracer** : déposer un `.pkt` (versions 4.1 à 9.0). Les activités `.pka` sont refusées : ce sont des contenus de cours protégés.
  L'aperçu montre la topologie et les signalements, sans rien enregistrer. On peut nommer
  les interfaces inconnues et typer les équipements « Autre », puis « Créer le projet ».
- **Importer un projet JSON** : un fichier exporté par InfraScope, par exemple
  `examples/demo-pme.infrascope.json` (projet de démonstration fictif).
- **Charger la démo** (quand la liste est vide) : importe ce même projet de démonstration en un clic.

## 2. Décrire l'infrastructure

- Glisser un équipement de la palette sur le canvas (ou cliquer dessus).
- Relier deux équipements en tirant depuis le point bas de l'un vers l'autre.
- Le panneau « Propriétés » édite l'élément sélectionné : nom, adresses, interfaces,
  criticité, et les champs propres au type (règles d'un firewall dans l'ordre d'évaluation,
  configuration IOS d'un routeur, services exposés d'un serveur, niveau de confiance et
  plage CIDR d'une zone…).
- `Ctrl+S` enregistre. Une saisie invalide (adresse, port) bloque l'enregistrement.

Plus le modèle est renseigné, plus l'analyse conclut : ajouter un équipement **Internet**,
indiquer la **criticité** des actifs et les **services exposés** des serveurs.

## 3. Analyser

Onglet **Analyse** → « Lancer l'analyse ». Chaque résultat indique sa gravité, sa nature
(confirmé, configuration suspecte, risque potentiel, données manquantes), les données
utilisées, le raisonnement, une recommandation et ses limites. « Montrer sur le schéma »
sélectionne les équipements concernés. Détail des règles : [ANALYSIS.md](ANALYSIS.md).

## 4. Simuler

Onglet **Simulation** :

- **Flux** : source, cible, protocole et port. Le résultat liste les chemins et, pour
  chacun, chaque contrôle rencontré (firewall, ACL, VTY, service) avec la règle décisive.
- **Chemins d'attaque** : scénarios **hypothétiques** depuis un point d'entrée supposé
  jusqu'aux actifs sensibles, avec pour chaque étape une mesure pour la couper.
- **Avant / après** : modifier le modèle, puis « Comparer avec la version enregistrée ».

Détail : [SIMULATION.md](SIMULATION.md).

## 5. Rapport

Barre d'outils de l'éditeur : **Rapport HTML** (s'ouvre dans un onglet ; imprimer en PDF
depuis le navigateur) ou **Markdown** (téléchargement). Le rapport porte sur la version
**enregistrée** : synthèse, origine des données, inventaire, résultats détaillés, scénarios
hypothétiques, méthode et limites. Les configurations ne sont pas reproduites.

## 6. Exporter, supprimer

« Exporter » (liste des projets) télécharge le projet en JSON. « Supprimer » l'efface de la
base locale. Voir [DATA.md](DATA.md).
