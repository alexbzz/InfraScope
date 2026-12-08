# Import Cisco Packet Tracer `.pkt` : étude de faisabilité

État : **décodage (`.pkt` → XML) validé sur 950 fichiers réels, de Packet Tracer 4.1 à 9.0**
(voir §5). Conversion vers le modèle InfraScope : voir [PKT_IMPORT.md](PKT_IMPORT.md).

## 1. Ce qu'est un `.pkt`

Ce n'est ni du texte ni du JSON. D'après le code source de pka2xml, un `.pkt` est
un **document XML** compressé (zlib), brouillé par des XOR, puis chiffré :

| Étape (décodage) | Opération |
|---|---|
| 1 | inversion de l'ordre des octets + XOR `(L - i·L) & 0xFF` |
| 2 | Twofish en mode EAX, clé fixe `0x89 × 16`, nonce `0x10 × 16`, tag 16 octets |
| 3 | XOR `(N - i) & 0xFF` |
| 4 | 4 octets big-endian (taille) + flux zlib → XML |

Le conteneur ancien (PT 4.1 à 5.3.2) n'utilise que les étapes 3 et 4. Le conteneur moderne
couvre PT 5.3.3 à 9.0.1, d'après la documentation de packet-tracer-pkt-format.
La clé est la même pour tous les fichiers : il n'y a aucun secret propre à l'utilisateur.

## 2. Projets existants évalués

| Projet | Langage | Licence | Couverture | Décision |
|---|---|---|---|---|
| [mircodz/pka2xml](https://github.com/mircodz/pka2xml) | C++ (Crypto++, libzip, re2) | BSD-2-Clause | format récent et ancien | **référence de l'algorithme** |
| [axcheron/ptexplorer](https://github.com/axcheron/ptexplorer) | Python | MIT | ancien format seulement | non retenu (pas de Twofish) |
| [aacanadaa/packet-tracer-pkt-format](https://github.com/aacanadaa/packet-tracer-pkt-format) (v3.1.1) | Python + Rust | **GPL-3.0** | 4.1 à 9.0.1, lecture et écriture, corpus | **oracle de test et documentation du format**, pas de dépendance |

Choix : **réécriture en Python pur** de l'algorithme de pka2xml (attribution dans
`codec.py`). Raisons : une seule stack (pas de compilation de Crypto++ dans Docker),
pas de sous-processus, limites de taille contrôlées. Aucune bibliothèque Python
maintenue ne fournit Twofish-EAX ; `twofish.py` et `eax.py` sont donc écrits ici et
validés :

- Twofish : vecteurs de test officiels (clés de 128, 192 et 256 bits, chaîne `ecb_tbl`) ;
- EAX : comparaison octet par octet avec l'EAX de pycryptodome (branché sur AES) ;
- codec : allers-retours, fichier corrompu rejeté (tag EAX), bombe zlib bloquée.

Performance : environ 2,7 s par Mo en Python pur sur un seul cœur. Le plus gros fichier du
corpus (5,7 Mo) prend donc une quinzaine de secondes. Ça reste acceptable pour un import
ponctuel. Si besoin, on pourra accélérer avec une extension C.

## 3. Risques

1. **Juridique (à trancher avant publication)** : le CLUF général de Cisco interdit
   de « reverse engineer, decompile, **decrypt** » sa technologie. Je n'ai pas pu lire
   le texte exact du SEULA de Packet Tracer. En droit européen, la directive
   2009/24/CE (art. 6) autorise certains actes à des fins d'interopérabilité, sous
   conditions strictes. pka2xml est public depuis 2020, mais ça ne vaut pas validation.
   → Recommandation : garder l'importeur `.pkt` comme **module isolé et désactivable**.
   Faire vérifier la question avant de le publier dans un dépôt open source public.
   Proposer en parallèle l'import de `show running-config` (aucun risque).
2. **Versions** : validé de 4.1 à 9.0 (§5). Une future version 9.x ou 10 peut changer la
   clé ou le schéma : le tag EAX détecte alors l'échec, et on affiche « non pris en charge ».
3. **Structure XML non documentée** : le schéma des balises (équipements, liens,
   positions, configurations) doit être **observé** sur de vrais fichiers, pas supposé.
   C'est pour ça que le mapping vers le modèle InfraScope n'est pas encore écrit.
4. **Données sensibles** : le XML contient les configurations, donc les mots de passe
   et secrets `enable`. Ils devront être masqués à l'import.
5. **Sécurité** : le fichier est une donnée non fiable. Le module limite l'entrée
   à 50 Mo et le XML à 200 Mo, et analyse le XML avec defusedxml (protection XXE et
   « billion laughs »). Il n'exécute rien.

## 4. Corpus de test réel

Les fichiers viennent de 40 dépôts publics. Le projet packet-tracer-pkt-format les recense
par empreinte SHA-256, sans les redistribuer : 33 de ces dépôts n'ont pas de licence.
On les utilise **localement, pour tester**, et on ne les versionne pas. Les supports de cours
Cisco Networking Academy (60 fichiers) sont exclus par défaut.

Récupération : cloner le dépôt dans un dossier à part, puis lancer son script.
Le script a été relu : il télécharge des archives GitHub fixes, les extrait en mode
`filter="data"` et ne garde que les fichiers dont l'empreinte figure dans le manifeste.

```
git clone --depth 1 https://github.com/aacanadaa/packet-tracer-pkt-format.git ~/src/pt-format
```

```
python3 -I ~/src/pt-format/corpus/fetch_corpus.py --out ~/Work/infrascope-corpus/files
```

```
INFRASCOPE_PKT_CORPUS=~/Work/infrascope-corpus/files .venv/bin/pytest -m corpus
```

`backend/tests/fixtures/pkt_corpus_manifest.tsv` stocke, pour chaque fichier, l'empreinte
du XML attendu, produite par l'oracle `pkt_core`. Le test n'a donc pas besoin de l'oracle
pour tourner.

**Licence** : `pkt_core` est sous GPL-3.0. L'importer dans InfraScope obligerait à
distribuer InfraScope sous GPL-3.0. Il ne sert donc qu'en outil externe de vérification :
aucun code n'en est copié. Les faits sur le format (balises, structure) ne sont pas
protégeables, et sa documentation peut guider le mapping.

## 5. Résultats (2026-12-07)

| Mesure | Résultat |
|---|---|
| Fichiers récupérés et vérifiés (SHA-256) | 950 sur 1 043 (93 ont disparu des dépôts d'origine) |
| Décodés par InfraScope | **950 / 950** |
| XML identique octet par octet à l'oracle `pkt_core` | **950 / 950** |
| Conteneur moderne (Twofish-EAX) / ancien (XOR + zlib) | 819 / 131 |
| Versions couvertes | 4.1, 4.2, 5.1, 5.2, 5.3, 6.0 à 6.3, 7.0 à 7.3, 8.0 à 8.2, 9.0 |

La concordance ne repose pas que sur l'oracle. Pour le conteneur moderne, le tag EAX
authentifie le contenu : une clé ou un algorithme faux ferait échouer chacun des 819 fichiers.

Peu d'exemples : 6.3 et 7.0 (1 fichier chacun), 4.2 (3) et 6.2 (9).
Non couvert : 9.0.1 en `.pka` d'activité notée. Ces fichiers sont décodés comme les autres,
mais leur contenu propre aux activités ne sert pas à InfraScope.

## 6. Outil d'inspection

La commande suivante affiche la structure d'un fichier, sans aucune valeur :

```
python -m infrascope.importers.pkt.inspect chemin/vers/fichier.pkt
```

Tes propres fichiers, déposés dans `backend/tests/fixtures/pkt/` (dossier ignoré par
git), sont décodés et importés automatiquement par les tests.
