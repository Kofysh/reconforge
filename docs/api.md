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
| `open_ports` | Couples (actif, port) dont une observation `open` existe |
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

Sur une écoute hors boucle locale, toutes les requêtes exigent
`Authorization: Bearer <jeton>`.

## Pagination

`page` (à partir de 1) et `per_page` (défaut 50, plafond 200), en paramètres de
requête optionnels.
