# API REST

Préfixe `/api/v1`. La spécification complète et à jour est servie à
`/api/v1/openapi.json` et sert à générer les types TypeScript du frontend.

## Points d'entrée

| Méthode | Chemin | Rôle |
|---|---|---|
| GET | `/health` | Vivacité du serveur et de la base |
| GET | `/settings` | Réglages effectifs du moteur, en lecture seule |
| GET | `/scopes` | Périmètres autorisés, en lecture seule |
| GET | `/stats/overview` | Compteurs du tableau de bord |
| POST | `/scans` | Création et lancement d'un scan |
| GET | `/scans` | Liste des scans, du plus récent au plus ancien |
| GET | `/scans/{id}` | Détail d'un scan |
| POST | `/scans/{id}/cancel` | Annulation d'un scan en cours |
| GET | `/scans/{id}/events` | Progression en Server-Sent Events |
| GET | `/assets` | Inventaire, trié par adresse |
| GET | `/scans/{id}/compare/{baseline}` | Différences entre deux scans |
| GET | `/assets/{id}/ports` | Ports observés, services et certificats |
| GET | `/assets/export.csv` | Inventaire au format CSV |
| GET | `/openapi.json` | Spécification OpenAPI |

Aucun verbe d'écriture n'existe sur `/scopes` : voir [securite.md](securite.md).

`GET /health` répond avec le statut HTTP 200 même si la base est indisponible.
Le corps distingue alors `status: "degraded"` et `database: false` de l'état
sain (`status: "ok"`, `database: true`). Un contrôle de santé doit donc lire le
corps, et pas seulement le code HTTP.

`GET /assets` expose l'inventaire brut, y compris les adresses sans port ouvert.
L'interface filtre ces adresses. `GET /assets/{id}/ports` renvoie les observations
historiques des ports, triées de la plus récente à la plus ancienne.
Les avis CVE renvoyés avec un actif proviennent seulement de son dernier bilan
de scan. Les anciennes lignes sans identifiant de scan restent en base mais
ne sont pas montrées comme des avis actuels avant un nouveau scan.
`GET /assets/export.csv` filtre d'abord les actifs dont le dernier bilan
contient un port ouvert, puis exporte au plus 10 000 de ces actifs visibles,
triés par adresse.

## Format d'erreur

```json
{
  "error": {
    "code": "scope_violation",
    "message": "la cible 192.168.1.0/24 ne figure dans aucun périmètre autorisé"
  }
}
```

Le champ `code` appartient à un ensemble **fini et stable**, sur lequel un
client peut s'appuyer sans analyser un message en langue naturelle.

| Code | HTTP | Signification |
|---|---|---|
| `validation_failed` | 400 | Requête mal formée ou valeur invalide |
| `unauthorized` | 401 | Jeton absent ou invalide |
| `scope_violation` | 403 | Cible hors des périmètres autorisés |
| `not_found` | 404 | Ressource inexistante |
| `conflict` | 409 | Opération incompatible avec l'état courant |
| `range_too_large` | 413 | Cible dépassant les plafonds du serveur |
| `too_many_scans` | 429 | Trop de scans simultanés |
| `internal` | 500 | Défaillance interne, sans aucun détail |

## Définition des compteurs

Chaque indicateur a une définition précise. Sans cela, « Open Ports » pourrait
désigner le nombre d'observations depuis toujours ou le nombre de ports
actuellement ouverts — deux chiffres très différents, dont l'écart ferait passer
le tableau de bord pour défectueux.

| Indicateur | Définition |
|---|---|
| `total_assets` | Actifs distincts jamais observés |
| `open_ports` | Somme des ports ouverts dans le dernier bilan de chaque actif ; un scan partiel sur d'autres ports remplace ce bilan visible |
| `detected_services` | Noms de services distincts **réellement identifiés**. Ne compte que les attributions `observed` : inclure les déductions d'après le port transformerait une convention en découverte |
| `completed_scans` | Scans en état `completed` |
| `active_scans` | Scans en état `pending` ou `running` |
| `failed_scans` | Scans en état `failed` ou `cancelled` |

## Flux d'événements

`GET /scans/{id}/events` ouvre un flux SSE pour un scan **en cours**. Un scan
terminé renvoie un `409` : son état complet est disponible en REST, et ouvrir un
flux vide n'aurait pas de sens.

Les messages portent un champ `type` : `started`, `port_open`, `probe_failed`,
`host_observed`, `os_identified`, `cve_matched`, `progress`, `finished`, ainsi
que les événements déjà persistés (`hostname_resolved`, `mac_resolved`,
`certificate_observed`). `host_observed` peut porter `icmp` (`reply`,
`no_reply`, `unavailable`) lorsque le TCP n'avait rien prouvé.

Un client lent peut perdre des messages — la diffusion fait au mieux, la
persistance reçoit tout. L'état complet reste interrogeable en REST.

## Authentification

Lorsqu'un jeton est configuré, **toutes** les routes sous `/api/v1` exigent
`Authorization: Bearer <jeton>`, y compris `/health` et `/openapi.json`, même
si le serveur écoute sur la boucle locale. Hors boucle locale, le serveur
refuse de démarrer sans jeton non vide. L'interface permet de saisir le jeton
pour ses appels API, y compris le flux SSE ; il n'est pas écrit dans un fichier
de configuration du navigateur.

## Pagination

`GET /assets` et `GET /scans` appliquent `page` (à partir de 1) et `per_page`
(50 par défaut, plafond 200). Les valeurs inférieures à 1 sont ramenées à 1 ;
une taille de page supérieure à 200 est ramenée à 200. Pour les scans, l'ordre
est du plus récent au plus ancien ; deux pages successives renvoient deux
tranches distinctes de cet historique.
