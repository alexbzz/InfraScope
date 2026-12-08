# Import Packet Tracer : règles de conversion vers le modèle InfraScope

Code : `backend/src/infrascope/importers/pkt/importer.py` (version 0.2.0).
Les règles ont été établies **en observant le corpus de 950 fichiers réels**
(PT 4.1 à 9.0), avec la documentation de packet-tracer-pkt-format comme guide.
Aucune règle ne repose sur une supposition non vérifiée.

## Ce qui est extrait

| Donnée InfraScope | Source XML | Confiance |
|---|---|---|
| Équipement : nom, modèle | `DEVICE/ENGINE/NAME`, `ENGINE/TYPE/@model` | extracted |
| Type d'équipement | `ENGINE/TYPE`, via une table fixe (le type PT est conservé dans `properties.pt_type`) | extracted |
| Position | `DEVICE/WORKSPACE/LOGICAL/X`, `Y`, multipliés par 2 (`metadata.import.position_scale`), car les cartes InfraScope sont plus larges que les icônes PT | extracted |
| Passerelle d'un poste | `ENGINE/GATEWAY` | extracted |
| Configuration (secrets masqués) | `ENGINE/RUNNINGCONFIG/LINE` | extracted |
| Interfaces, IP, VLAN d'accès, dot1Q, `shutdown`, description | analyse IOS de la configuration | extracted |
| Routes statiques | lignes `ip route` | extracted |
| VLAN déclarés | `ENGINE/VTP/VLANS/VLAN/@number`, `@name` | extracted |
| Lien | `LINKS/LINK/CABLE/FROM`, `TO` → `ENGINE/SAVE_REF_ID`, ou position dans `DEVICES` pour les fichiers anciens | extracted |
| Interfaces d'un lien | les deux `CABLE/PORT` (origine, puis destination) | extracted |
| Type de lien | `LINK/TYPE` (`eCopper` → ethernet, `eSerial` → serial…) | extracted |
| IP, masque et MAC d'un port | `PORT/IP`, `PORT/SUBNET`, `PORT/MACADDRESS` | voir ci-dessous |

### Rattacher un port physique à une interface nommée

Les éléments `PORT` n'ont **pas de nom** dans le XML. Les noms viennent des câbles et de
la configuration. Un port portant une adresse IP est rattaché selon cet ordre :

1. **Même IP** qu'une interface de la configuration → on enrichit l'interface (ajout de la MAC). Confiance *extracted*.
2. L'équipement n'a **qu'une interface nommée et qu'un port adressé** → rattachement *inferred*, avec un signalement `pkt.interface.port_attached_by_inference`. C'est le cas typique d'un PC.
3. Sinon, l'interface est créée avec un nom provisoire, `FastEthernet (port n°k, nom inconnu)`, une confiance *unknown* et un avertissement. **L'utilisateur la corrige dans l'aperçu.**

## Ce qui n'est volontairement pas extrait

- **Les activités `.pka`** : refusées, par l'extension avant tout déchiffrement, et par la balise racine si l'extension a été changée. Ce sont des contenus de cours protégés (corrigés inclus) ; InfraScope ne lit que vos propres fichiers `.pkt`.
- **Mots de passe hors configuration** : mot de passe de l'activité, `OPTIONS/PASS`, VTP, comptes des serveurs. Ils ne sont jamais lus, car l'import fonctionne par liste blanche de champs.
- **Associations Wi-Fi** : ce ne sont pas des liens dans le XML. Un appareil sans fil apparaît donc isolé, avec le signalement `pkt.interface.wireless_unlinked`.
- **ACL et règles de firewall** : elles restent dans la configuration conservée, où le moteur d'analyse les lit (docs/ANALYSIS.md).
- **Configuration de démarrage, services des serveurs (DHCP, DNS, HTTP), vue physique, dessins, notes.**
- **Objets physiques non reliés** (« Power Distribution Device », « Wall Mount ») : écartés avec un signalement.

## Masquage des secrets

`importers/common/ios.py` reconnaît 17 formes de secrets IOS, chacune testée :
`enable secret`/`password`, `username … secret`/`password`, `password` des lignes,
`snmp-server community`, `key-string`, clés ISAKMP, TACACS+ et RADIUS, OSPF, NTP, PPP,
HSRP, BGP, `pre-shared-key`, `wpa-psk`.
La valeur est remplacée par `<masqué>`. Le nombre de secrets masqués est signalé, sans les valeurs.
**Limite** : une forme non listée ne serait pas masquée. Toute nouvelle forme rencontrée doit être ajoutée avec son test.

## Résultats sur le corpus (2026-12-07)

| Mesure | Valeur |
|---|---|
| Fichiers importés sans erreur | **950 / 950** |
| Équipements / liens importés | 13 764 / 12 847 |
| Liens dont les deux interfaces sont nommées | 12 847 / 12 847 |
| Liens écartés (extrémité introuvable) | 3 |
| Interfaces adressées : extracted / inferred / unknown | 8 231 / 4 204 / 539 |
| Secrets masqués | 6 729 |

Les 539 noms inconnus concernent surtout des appareils sans fil : PDA, tablettes, PC et portables en Wi-Fi.

## Écran d'import (frontend)

`frontend/src/import/` : dépôt du fichier, puis **aperçu non enregistré** (topologie en
lecture seule, résumé, signalements groupés par gravité ; un clic sur un signalement mène à
l'équipement concerné).

Corrections possibles avant validation :
- nommer les interfaces de nom inconnu ;
- choisir un type pour les équipements « Autre », ou les retirer.

Chaque correction est tracée dans `properties.user_corrections` de l'élément. Une interface
renommée passe en confiance *declared*. À la création, `metadata.import` reçoit le décompte
des signalements par code (`issue_counts`) et la date de validation, pour le futur rapport.
Un fichier non pris en charge affiche le message du serveur, sans aucun résultat simulé.

## Tests

- `tests/test_pkt_importer.py` : documents synthétiques reprenant la structure observée
  (références `save-ref-id` et par position, refus des activités `.pka`, extrémité
  introuvable, port sans nom, Wi-Fi, absence de secret dans le JSON exporté).
- `frontend/e2e/import.spec.ts` : parcours complet sur un `.pkt` synthétique généré par
  `backend/tests/make_pkt_fixture.py`, et refus d'un fichier aléatoire.
- `tests/test_pkt_corpus.py -m corpus` : décodage identique à l'oracle, plus import sans
  erreur et sans `enable secret` en clair, sur tout le corpus.
