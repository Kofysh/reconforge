# Architecture

## Vue d'ensemble

ReconForge est un workspace Cargo de quatre crates, plus un frontend SvelteKit
compilé en fichiers statiques et embarqué dans l'exécutable.

```
              recon-core        modèles métier, CIDR, périmètres, ports
            /            \
   recon-engine        recon-storage
            \            /      moteur de scan  |  persistance SQLite
              recon-api         API REST, SSE, frontend embarqué
```

## Le découpage et sa raison d'être

| Crate | Responsabilité | Ce qu'elle ne fait pas |
|---|---|---|
| `recon-core` | Types partagés, validation CIDR IPv4 et IPv6, politique de périmètres, spécification de ports | Aucune entrée-sortie, aucun socket, aucune base |
| `recon-engine` | Découverte et sondage TCP, concurrence, annulation, limitation de débit | Ne persiste rien, n'appelle personne |
| `recon-storage` | Schéma, migrations, dépôts, écrivain unique | Ne décide d'aucune politique |
| `recon-api` | HTTP, configuration, orchestration des scans, authentification | Ne contient aucune logique de scan |

### `recon-engine` ne dépend pas de `recon-storage`

C'est la décision structurante du projet. Le moteur publie ce qu'il observe sur
un canal `mpsc` et laisse son appelant décider du traitement.

Sans cette séparation, tester le moteur exigerait une base de données : chaque
test devrait en créer une, la migrer, puis l'interroger pour vérifier ce qui a
été observé. Avec elle, un test exécute un scan complet et collecte les
événements dans un `Vec`. Les neuf tests d'intégration du moteur n'ouvrent
aucune base.

La dépendance inverse existe : `recon-storage` connaît `EngineEvent`, puisque
son consommateur draine ce canal. Le graphe reste acyclique.

### L'autorisation est garantie par le type

`run_scan` n'accepte qu'un `ScanPlan`, dont `ScanPlan::authorize` est l'unique
constructeur. Lancer un scan sur une cible qui n'a pas franchi le contrôle de
périmètre **ne compile pas**. Ce n'est pas une convention qu'on peut oublier
d'appliquer, c'est une impossibilité.

## Flux d'un scan

```
POST /api/v1/scans
      │
      ├─▶ ScanPlan::authorize  ──▶ 403 si hors périmètre, 413 si trop grand
      ├─▶ insertion du scan en base (état « pending »)
      └─▶ tâche de fond
             │
             ├─ acquisition d'un permis (sémaphore : scans simultanés bornés)
             │
             moteur ──mpsc──▶ dérivation ──┬──mpsc──▶ écrivain unique ──▶ SQLite
                                           └──broadcast──▶ clients SSE
```

La dérivation sépare deux exigences contradictoires : la persistance doit tout
recevoir, la diffusion peut perdre des messages. Un client SSE lent ne ralentit
donc jamais le moteur, et l'état complet reste interrogeable en REST.

## Frontend

Application monopage compilée par `adapter-static`, servie par Axum via
`rust-embed`. Les routes d'API sont montées **avant** le repli monopage : une
route d'API inconnue renvoie un 404 JSON, jamais une page HTML avec un code 200.

Les types TypeScript sont générés depuis la spécification OpenAPI du serveur.
Une modification de l'API qui casserait le client apparaît comme un diff au
moment du commit, et non comme une panne à l'exécution. La CI vérifie l'absence
de dérive.

## Choix écartés

| Envisagé | Retenu | Raison |
|---|---|---|
| Surcouche de `nmap` | Moteur natif | Le §3 l'exige, et aucun processus externe n'est lancé : l'injection de commandes est structurellement absente |
| Redis ou RabbitMQ | Sémaphore et table en mémoire | Le §6 proscrit une file externe tant qu'une solution interne suffit |
| `JoinSet` alimenté en boucle | `buffer_unordered` | Contre-pression : une sonde n'est créée que lorsqu'une place se libère |
| `utoipa-swagger-ui` | Document OpenAPI seul | Téléchargerait Swagger UI pendant la compilation, pour un confort dont le projet n'a pas besoin |
| Trait `ObservationSink` | Canal `mpsc` | Pas de trait asynchrone à écrire, et le même flux sert la persistance et le temps réel |
