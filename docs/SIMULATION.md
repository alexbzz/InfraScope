# Simulation de flux et Attack Path Explorer

Code : `backend/src/infrascope/simulation/` (version 0.1.0). API :
`POST /api/simulation/flow` et `POST /api/simulation/attack-paths` (projet dans le corps,
jamais modifié ni enregistré). Interface : onglet « Simulation » de l'éditeur.

**Tout est calculé sur le modèle** : aucun paquet n'est envoyé, aucun équipement réel n'est
contacté. Chaque réponse porte `simulation: true` et un avertissement.

## Simulation d'un flux

Question posée : « dans ce modèle, un flux TCP/UDP/ICMP de A vers B est-il autorisé ? »

1. **Chemins** : les k plus courts chemins simples du graphe (3 par défaut, 10 au plus).
   Les postes, serveurs et bases de données ne servent jamais de transit.
2. **Adresses** : la première IPv4 de l'interface du chemin (sinon de l'équipement) ; une
   adresse source peut être imposée. Internet = « adresse publique quelconque » : elle
   n'appartient à aucune plage privée (RFC 1918, CGNAT, loopback, link-local), le reste est
   indécidable. Une zone vaut sa plage CIDR.
3. **Contrôles évalués, dans l'ordre du chemin** :

| Contrôle | Où | Évaluation |
|---|---|---|
| Interface désactivée | interfaces du lien | `admin_down` → bloque |
| Firewall | équipements de transit de type firewall | règles saisies, première correspondance ; sans correspondance : refus par défaut (hypothèse affichée) ; sans règle : inconnu |
| ACL entrante / sortante | `ip access-group … in/out` sur l'interface du chemin | ACL IOS standard et étendues, numérotées ou nommées, refus implicite final |
| Lignes VTY | cible IOS, TCP 22/23 | `transport input`, puis `access-class` |
| Service | cible | service déclaré → autorise ; non déclaré → inconnu |

4. **Verdict** : un refus bloque le chemin ; sinon un contrôle inconnu rend le chemin
   indéterminé. Le flux est « autorisé » si au moins un chemin l'est, « bloqué » si tous le
   sont, « indéterminé » sinon, « aucun chemin » s'il n'y en a pas.

### Évaluation des ACL : logique à trois valeurs

Chaque entrée renvoie « correspond », « ne correspond pas » ou « indécidable ». Une entrée
indécidable rencontrée avant toute correspondance rend le verdict **inconnu**, jamais
« autorisé ». Sont indécidables : adresse inconnue, plage qui recouvre partiellement l'entrée,
condition sur le port source (éphémère), object-groups, options non reconnues, ACL
référencée mais absente. `established` ne correspond pas à l'ouverture d'une connexion. Les
protocoles autres que TCP/UDP/ICMP (gre, ospf…) ne correspondent jamais au flux simulé.

## Attack Path Explorer

Question posée : « depuis un point d'entrée supposé, quels enchaînements d'accès réseau le
modèle n'empêche-t-il pas jusqu'aux actifs sensibles ? »

- **Points d'entrée** : choisis, ou par défaut Internet et les zones non fiables (avec CIDR).
- **Cibles** : choisies, ou par défaut les bases de données et les équipements de criticité
  élevée ou critique.
- **Une étape A → B** existe si un flux de A vers un **service déclaré** de B (ou vers
  l'administration SSH/Telnet d'une configuration IOS) est autorisé ou indéterminé. On
  **suppose** alors que B pourrait servir d'étape suivante. Aucune technique d'exploitation
  n'est décrite, supposée ou testée ; l'authentification et les correctifs sont ignorés.
- Exploration en largeur, 4 étapes au plus (6 au maximum), 3 000 évaluations de flux au plus.
- **Classement** : d'abord le moins d'étapes non tranchées, puis le moins d'étapes, puis le
  plus de facteurs aggravants (résultats de l'analyse sur les équipements traversés).
- **Pour chaque étape** : le chemin réseau, les contrôles rencontrés, les facteurs aggravants,
  et une mesure pour la couper (filtrer sur un équipement du chemin, ou isoler la cible).

## Avant / après

Dans l'éditeur, « Comparer avec la version enregistrée » rejoue la même simulation (ou la
même analyse) sur la version enregistrée du projet : on modifie le modèle (règle, ACL,
segmentation), on compare, puis on enregistre si la mesure convient. Le projet n'est jamais
modifié par une simulation.

## Limites

- Pas de routage : tout chemin du graphe est supposé empruntable.
- Pas de NAT, de cloisonnement VLAN, d'état des connexions, de trafic retour ni d'IPv6.
- Syntaxes ASA, NX-OS, object-groups, ACL réflexives : verdict inconnu.
- Liens parallèles entre deux équipements : un seul est retenu (le premier par identifiant).
- Associations Wi-Fi absentes du modèle : ignorées.

## Résultats sur le corpus (950 fichiers, 2026-12-07)

Aucune erreur ; aucune entrée d'ACL réelle non interprétée. Flux simulés (10 paires × 3 flux
par fichier) : 4 847 autorisés, 2 143 bloqués, 10 053 indéterminés, 2 544 sans chemin. Les
« indéterminés » viennent surtout de services non déclarés sur la cible : les fichiers
Packet Tracer n'en décrivent pas (l'import ne lit pas les services des serveurs PT). Les
blocages « interface désactivée » ont été vérifiés : toutes les interfaces concernées ont
`shutdown` dans leur configuration. Explorateur : environ 5 s sur le plus gros projet (150 équipements), moins de 1 s ailleurs. Rapport : 950 rapports générés, 0,2 s au plus, aucun secret ni script.

## Tests

`tests/test_sim_acl.py` (évaluateur d'ACL), `tests/test_simulation.py` (flux, firewall,
VTY, explorateur multi-étapes et contre-test, API), `frontend/e2e/simulation.spec.ts`.
