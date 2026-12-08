# Données conservées par InfraScope

InfraScope fonctionne en local et **n'envoie aucune donnée à un service externe**.

| Donnée | Emplacement | Contenu |
|---|---|---|
| Projets | SQLite : `backend/data/infrascope.db` en local (variable `INFRASCOPE_DB`) ; volume Docker `infrascope-data` | modèle normalisé en JSON : équipements, interfaces, liens, configurations **avec secrets masqués** |
| Fichiers importés (.pkt, JSON) | **non conservés** | lus en mémoire, convertis, puis oubliés ; le fichier d'origine n'est jamais modifié |
| Aperçu d'import | **non conservé** côté serveur | renvoyé au navigateur ; il n'est enregistré que si l'utilisateur valide |
| Analyses, simulations | **non conservées** | calculées à la demande sur le projet envoyé, qui n'est ni modifié ni enregistré |
| Rapports | **non conservés** côté serveur | générés à chaque demande depuis la version enregistrée ; les configurations n'y sont pas reproduites |

## Secrets

Les secrets des configurations IOS (17 formes reconnues, voir PKT_IMPORT.md) sont
remplacés par `<masqué>` **avant** tout stockage. Les mots de passe propres à Packet
Tracer (activité, options, VTP, comptes des serveurs) ne sont jamais lus.
Une forme de secret non reconnue resterait en clair : c'est une limite connue.

## Supprimer ses données

Supprimer un projet dans l'interface (ou `DELETE /api/projects/{id}`) l'efface de la base.
Pour tout effacer : supprimer le fichier `infrascope.db` (avec `-wal` et `-shm`) ou le volume
Docker (`docker volume rm infrascope_infrascope-data`).
