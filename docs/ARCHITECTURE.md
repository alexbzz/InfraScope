# InfraScope : architecture

## 1. Vue d'ensemble

```
┌──────────── Frontend (React + TS + Vite) ────────────┐
│ Éditeur React Flow │ Assistant d'import │ Analyse │ Attack Path Explorer │ Rapport │
└───────────────────────────┬──────────────────────────┘
                            │ REST/JSON (OpenAPI généré par FastAPI)
┌──────────── Backend (FastAPI + Pydantic) ────────────┐
│ api/          routes HTTP, validation des uploads           │
│ model/        modèle normalisé (Pydantic) = contrat unique  │
│ importers/    1 module par format -> ImportResult           │
│ analysis/     moteur de règles déterministe -> Finding      │
│ simulation/   graphe NetworkX, chemins, scénarios avant/après│
│ reports/      génération du rapport (HTML puis PDF)         │
│ storage/      SQLite (projets stockés en JSON versionné)    │
└──────────────────────────────────────────────────────┘
```

Principes :
- Le **modèle normalisé** est la seule interface entre les modules. Les importeurs
  ne connaissent pas l'analyse, et l'analyse ne connaît pas les formats.
- Le **moteur est déterministe** : même projet en entrée, mêmes résultats en sortie.
  Chaque résultat cite la règle et les données qui l'ont produit.
- **Provenance et confiance** sur chaque élément importé ou déduit.
- Tout fonctionne en local, sans réseau. L'IA éventuelle reste optionnelle et ne
  reçoit rien sans consentement.

### Contrat des importeurs

```python
class Importer(Protocol):
    format_id: str                       # "pkt", "ios-config", "drawio"...
    def sniff(self, data: bytes, filename: str) -> bool: ...
    def parse(self, data: bytes, filename: str) -> ImportResult: ...

class ImportResult(BaseModel):
    project: NetworkProject              # brouillon, non enregistré
    issues: list[ImportIssue]            # inconnu, déduit, ignoré, secret masqué
    stats: dict[str, int]
```

L'aperçu est affiché à partir de `ImportResult`. L'utilisateur corrige, puis valide,
et c'est seulement là que le projet est enregistré.

## 2. Risques techniques

| Risque | Impact | Mitigation |
|---|---|---|
| Format `.pkt` chiffré, non documenté, variable selon les versions | élevé | décodeur isolé, tests sur fichiers réels par version, message explicite « version non prise en charge » |
| Question juridique sur le déchiffrement du `.pkt` | élevé | voir `PKT_FEASIBILITY.md` §3 : module désactivable, importeur IOS en alternative |
| Analyse des ACL et des firewalls (ordre des règles, wildcards, NAT) | moyen | commencer par des ACL standard et étendues IOS, signaler tout ce qui n'est pas interprété |
| Explosion combinatoire des chemins | moyen | `all_simple_paths` avec une profondeur limitée et k chemins les plus courts |
| Faux sentiment de sécurité | moyen | vocabulaire imposé : *risque potentiel*, *configuration suspecte*, *confirmé* (jamais sans preuve dans les données) |

## 3. Structure du dépôt

```
infrascope/
├── docker-compose.yml
├── docs/                  ARCHITECTURE.md, PKT_FEASIBILITY.md, DATA.md (données conservées)
├── backend/
│   ├── pyproject.toml
│   ├── src/infrascope/
│   │   ├── main.py        app FastAPI
│   │   ├── api/
│   │   ├── model/         project.py, flow.py, provenance.py
│   │   ├── importers/     base.py, registry.py, pkt/, ios_config/ (plus tard)
│   │   ├── analysis/      engine.py, rules/ (1 fichier par règle)
│   │   ├── simulation/    graph.py, paths.py, scenario.py
│   │   ├── reports/
│   │   └── storage/
│   └── tests/             fixtures/ (projets d'exemple, .pkt réels non versionnés)
└── frontend/
    ├── package.json
    └── src/
        ├── api/           client typé (généré depuis l'OpenAPI)
        ├── editor/        canvas, palette, panneau de propriétés
        ├── import/        assistant d'import et aperçu
        ├── analysis/  paths/  report/
        └── components/
```

Composants : **contrôles HTML natifs et CSS simple** (décision de la phase 2).
Libellés, `aria-invalid`, `role="alert"` et navigation au clavier suffisent à l'éditeur
sans dépendance. Radix UI reste l'option retenue si des composants complexes deviennent
nécessaires (menus, boîtes de dialogue modales, info-bulles).

Éditeur (`frontend/src/editor/`) : le projet (`NetworkProject`) est l'unique source de
vérité. `model.ts` regroupe des fonctions pures, testées : ajouter, déplacer, relier,
supprimer. React Flow 13 n'est qu'une vue : il remonte les déplacements, liaisons,
suppressions et sélections. `validateProject.ts` bloque l'enregistrement tant que des erreurs
restent, et le serveur revalide tout.

TypeScript est fixé en **5.x** : la 7.x (native) n'expose plus l'API du compilateur dont
dépend `openapi-typescript`, le générateur du client typé.
Une alternative plus « clé en main » serait Mantine.

## 4. Modèle de données

Ajouts par rapport au cahier des charges, avec la raison :
- `Provenance` est un objet et non une chaîne : format, fichier, chemin XML ou ligne,
  version de l'importeur. Ça permet de remonter à la source exacte.
- `confidence` est une énumération et non un nombre : un 0,73 sans méthode serait trompeur.
- `NetworkProject` contient aussi `flows` et `zones`, nécessaires à l'analyse.
- `NetworkNode` reçoit `zone_id` et `criticality`, pour les règles sur les actifs sensibles.
- `schema_version` pour pouvoir faire migrer les fichiers JSON plus tard.
- Ajouts faits en écrivant l'import `.pkt` (code : `backend/src/infrascope/model/project.py`) :
  - `DeviceType.OTHER`, pour les imprimantes, modems, téléphones IP… : le corpus en contient 34 types ;
  - `connection_type` gagne `coaxial` et `phone`, présents dans les fichiers ;
  - `NetworkInterface` reçoit `source` et `confidence`, car le nom d'un port peut être déduit, voire inconnu ;
  - `NetworkEdge` reçoit `properties`, pour conserver le type de câble d'origine ;
  - dans `NetworkFlow`, la provenance s'appelle `provenance`, car `source` désigne déjà l'origine du flux ;
  - les adresses MAC sont normalisées au format `aa:bb:cc:dd:ee:ff`, en acceptant le format Cisco `aabb.ccdd.eeff`.

```python
class Confidence(str, Enum):
    DECLARED = "declared"    # saisi par l'utilisateur
    EXTRACTED = "extracted"  # lu tel quel dans la source
    INFERRED = "inferred"    # déduit (ex. : sous-réseau calculé depuis IP/masque)
    UNKNOWN = "unknown"

class Provenance(BaseModel):
    origin: Literal["manual", "import", "simulation"]
    format_id: str | None = None
    file_name: str | None = None
    locator: str | None = None          # ex. "/PACKETTRACER5/NETWORK/DEVICES/DEVICE[3]"
    importer_version: str | None = None

class NetworkInterface(BaseModel):
    id: str; name: str
    ip_addresses: list[IPv4Interface | IPv6Interface] = []
    mac_address: str | None = None      # validé (format MAC)
    vlan_id: int | None = Field(None, ge=1, le=4094)
    subnet: IPv4Network | IPv6Network | None = None
    status: Literal["up", "down", "admin_down", "unknown"] = "unknown"
    properties: dict[str, JsonValue] = {}

class NetworkNode(BaseModel):
    id: str; name: str
    device_type: DeviceType             # router, switch, firewall, server, workstation,
                                        # database, wifi_ap, cloud, internet, zone
    vendor: str | None = None; model: str | None = None
    position: Position | None = None
    interfaces: list[NetworkInterface] = []
    zone_id: str | None = None
    criticality: Literal["low", "medium", "high", "critical"] | None = None
    properties: dict[str, JsonValue] = {}   # routes, ACL brutes, etc. selon le type
    source: Provenance; confidence: Confidence

class NetworkEdge(BaseModel):
    id: str
    source_node_id: str; source_interface_id: str | None = None
    target_node_id: str; target_interface_id: str | None = None
    connection_type: Literal["ethernet", "fiber", "serial", "wireless", "logical", "unknown"]
    source: Provenance; confidence: Confidence

class NetworkFlow(BaseModel):
    id: str
    source: FlowEndpoint; destination: FlowEndpoint   # nœud, zone, sous-réseau ou "any"
    protocol: Literal["tcp", "udp", "icmp", "ip", "any"]
    port: PortRange | None = None
    action: Literal["allow", "deny"]
    source_rule: str | None = None      # ex. "R1 ACL 101 ligne 20"
    source: Provenance; confidence: Confidence

class NetworkProject(BaseModel):
    schema_version: Literal[1] = 1
    id: str; name: str; description: str = ""
    nodes: list[NetworkNode]; edges: list[NetworkEdge]
    flows: list[NetworkFlow] = []; zones: list[Zone] = []
    metadata: dict[str, JsonValue] = {}
    created_at: datetime; updated_at: datetime
    # validateurs : ids uniques, arêtes vers des nœuds et interfaces existants
```

Résultat d'analyse :

```python
class Finding(BaseModel):
    rule_id: str; title: str; description: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    kind: Literal["potential_risk", "suspicious_config", "confirmed", "missing_data"]
    affected: list[ElementRef]; evidence: list[Evidence]
    reasoning: str; recommendation: str; limitations: str
```

## 5. Tâches et critères d'acceptation

| # | Tâche | Critère d'acceptation |
|---|---|---|
| 0 | **Faisabilité `.pkt`** (fait) | décodeur testé (vecteurs officiels, allers-retours) ; 950 fichiers réels, PT 4.1 à 9.0, XML identique à l'oracle |
| 1.1 | Squelette backend FastAPI + Docker (**fait**, pile Docker vérifiée sur le port 8080) | `docker compose up`, puis `GET /api/health` répond 200 |
| 1.2 | Modèle Pydantic (**fait**) | tests : projet valide accepté ; ids dupliqués, arête orpheline, VLAN 5000 et IP invalide rejetés |
| 1.3 | Stockage SQLite + import/export JSON (**fait**) | aller-retour export → import identique ; CRUD de projet testé |
| 1.4 | Squelette frontend (**fait**) | `npm run dev`, `npm test` et `npm run build` passent ; client API typé |
| 2.1 | Canvas et palette des 10 types d'équipements (**fait**) | ajout par glisser-déposer, déplacement, suppression, liaison (tests composants + e2e Playwright) |
| 2.2 | Panneau de propriétés selon le type (**fait**) | champs propres à chaque type, validation côté client et serveur |
| 2.3 | Sauvegarde et rechargement (**fait**) | positions et propriétés conservées après rechargement |
| 3.1 | Mapping XML `.pkt` → modèle (**fait**, voir PKT_IMPORT.md) | sur les fichiers réels : équipements, noms, modèles, liens, positions. Tout champ non trouvé est signalé, jamais inventé |
| 3.2 | Extraction de config (IP, VLAN, routes) + masquage des secrets (**fait**) | test : `enable secret`/`password` n'apparaissent jamais en clair dans le projet |
| 3.3 | Assistant d'import (dépôt → aperçu → corrections → validation) (**fait**) | fichier non pris en charge = message explicite, sans résultat simulé |
| 4.x | Moteur de règles + 11 premières règles (**fait**, voir ANALYSIS.md) | chaque règle a des tests positif, négatif et « données manquantes » |
| 5.x | Chemins, explorateur, avant/après (**fait**, voir SIMULATION.md) | chemins justifiés étape par étape ; les scénarios ne modifient jamais le projet source |
| 6.x | Rapport, exemples, documentation (**fait**, voir GUIDE.md) | rapport généré sur un projet de démo, relu |

## 6. Ce que la première version contiendra réellement

**v0.1 (phases 1 et 2)** : éditeur manuel, sauvegarde locale, import/export JSON.
**v0.2 (phase 3)** : import `.pkt` pour les versions validées sur le corpus (4.1 à 9.0),
listées explicitement dans la documentation. Toute autre version recevra le
message « non prise en charge ».
**v0.3 (phase 3)** : assistant d'import avec corrections.
**v0.4 (phase 4)** : moteur d'analyse, 11 règles (docs/ANALYSIS.md).
**v0.5 (phases 5 et 6)** : simulation de flux, Attack Path Explorer, avant/après, rapport
HTML/Markdown, projet de démonstration, guide d'utilisation.
Pas de scan réseau, pas d'IA, pas d'autres formats d'import pour l'instant.
