# Moteur d'analyse de sécurité

Code : `backend/src/infrascope/analysis/` (moteur 0.1.0). API : `POST /api/analysis`
(projet dans le corps, enregistré ou non, jamais modifié ni enregistré) et
`GET /api/analysis/rules`. Interface : onglet « Analyse » de l'éditeur.

## Principes

- **Déterministe** : même projet, mêmes résultats, mêmes identifiants (`règle:hachage`).
- **Explicable** : chaque résultat donne les éléments concernés, les **données utilisées**
  (avec leur provenance et, pour une configuration, le numéro de ligne), le raisonnement,
  une recommandation et ses **limites**.
- **Prudent** : aucune valeur par défaut d'IOS n'est supposée. En cas de doute, le résultat
  est classé « risque potentiel » ou « données manquantes », jamais « confirmé ».
- **Isolé** : une règle qui plante est signalée dans `errors`, les autres s'exécutent.

Nature d'un résultat :

| Nature | Sens |
|---|---|
| confirmé | établi par les données du modèle (ex. adresse IP en double) |
| configuration suspecte | la configuration est écrite ainsi ; l'impact n'est pas démontré |
| risque potentiel | dépend d'hypothèses que le modèle ne permet pas de vérifier |
| données manquantes | le moteur ne peut pas conclure |

Gravité : fixée par la règle, relevée d'un cran si l'élément a une criticité élevée ou
critique. Tri : gravité, puis nature (confirmé d'abord), puis règle.

## Règles

| Règle | Détecte | Nature | Données |
|---|---|---|---|
| IOS-001 | `enable password` / `username … password` au lieu de `secret` | config. suspecte | `running_config` |
| IOS-002 | `transport input telnet`/`all` sur les VTY ; sans `transport input` : risque potentiel (défaut dépendant de la version) | config. suspecte / risque potentiel | `running_config` |
| IOS-003 | lignes VTY sans `access-class` (hors `transport input none`) | risque potentiel | `running_config` |
| IOS-004 | `snmp-server community` ; gravité selon RO/RW et présence d'une ACL | config. suspecte | `running_config` |
| IOS-005 | ACL dont la première entrée autorise tout ; ACL jamais référencée (sauf `sl_def_acl`, ACL système d'IOS-XE) | config. suspecte | `running_config` |
| FW-001 | règle « autoriser any → any » ; règle incomplète (données manquantes) | config. suspecte | `firewall_rules` |
| FW-002 | règle entièrement couverte par une règle précédente (redondante, ou contradictoire) | config. suspecte | `firewall_rules` |
| SVC-001 | service déclaré en clair (Telnet, FTP, TFTP, HTTP, POP3, IMAP, SNMP, LDAP, rlogin, rsh, VNC) | risque potentiel | `services` |
| TOPO-001 | même IP sur deux équipements différents ; lien direct entre sous-réseaux IPv4 différents | confirmé | interfaces, liens |
| EXPO-001 | actif sensible (base de données, criticité élevée/critique) relié à Internet ou à une zone non fiable par un chemin **sans firewall** | risque potentiel | topologie |
| DATA-001 | firewall sans règle, équipement L3 sans IP, lien sans interface, type « Autre », interface au nom inconnu, zone incomplète | données manquantes | modèle |

FW-002 compare les règles de façon prudente : si une couverture n'est pas certaine (ex.
« tous ports » face à une plage), la règle n'est **pas** déclarée masquée.

## Limites connues

- Les ACL des routeurs, le routage, le NAT et l'état des connexions **ne sont pas évalués le
  long d'un chemin** : c'est l'objet de la simulation (phase 5). EXPO-001 le rappelle.
- Un firewall présent sur un chemin n'est pas une preuve de filtrage correct.
- Associations Wi-Fi absentes du modèle : ignorées.
- Seule la configuration IOS (texte) est lue ; ASA, NX-OS et autres syntaxes ne le sont pas.
- Une zone n'agit sur l'exposition que si elle a un niveau de confiance « non fiable » et
  une plage CIDR (les équipements dont une adresse est dans la plage sont des points d'entrée).

## Résultats sur le corpus (950 fichiers Packet Tracer, 2026-12-07)

Aucune erreur de règle, aucune valeur secrète dans les résultats, moins de 0,1 s par projet.

| Règle | Résultats |
|---|---|
| IOS-001 | 1 043 |
| IOS-002 (Telnet explicite / non déclaré) | 27 / 5 629 |
| IOS-003 | 5 946 |
| IOS-004 | 510 |
| IOS-005 | 27 |
| TOPO-001 | 188 |
| DATA-001 | 671 |
| EXPO-001 | 950 « données manquantes » |

EXPO-001 ne conclut sur aucun fichier : un fichier Packet Tracer ne déclare ni Internet ni
la sensibilité des actifs, et le moteur ne les devine pas. Il faut les indiquer dans l'éditeur.
Un échantillon a été vérifié à la main ; il a conduit à exclure `sl_def_acl` et les adresses
identiques sur un même équipement (ports internes du WLC Packet Tracer).

## Tests

`backend/tests/test_analysis.py` : pour chaque règle, cas positif, cas négatif et, quand
la règle en a un, cas « données manquantes » ; déterminisme, tri, lecture seule, isolement
d'une règle défaillante, API. `frontend/e2e/analysis.spec.ts` : parcours dans l'éditeur
(lancement, détail, « montrer sur le schéma », filtre, résultat périmé).
