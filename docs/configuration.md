# Configuration

Le fichier TOML est la source de vérité. `reconforge.example.toml` documente
chaque option.

Le chemin par défaut est `reconforge.toml` dans le répertoire de travail, et
peut être imposé par `RECONFORGE_CONFIG`.

**En l'absence de fichier, le serveur démarre sans aucun périmètre autorisé et
refuse toute cible.** La sécurité de l'outil ne doit pas dépendre d'un oubli.

## Sections

### `[server]`

| Clé | Défaut | Rôle |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Adresse d'écoute |
| `token` | absent | Jeton exigé hors boucle locale |

Le serveur **refuse de démarrer** sur une interface routable sans jeton. Un
jeton vide ou fait d'espaces compte comme absent.
Lorsqu'un jeton est défini, toutes les routes de l'API l'exigent aussi sur
la boucle locale. Le bouton **Jeton API** de l'interface permet de le saisir
pour les appels du navigateur. Le secret reste dans la session de l'onglet.

### `[storage]`

| Clé | Défaut | Rôle |
|---|---|---|
| `path` | `reconforge.db` | Fichier SQLite. Créé et migré au démarrage |

### `[engine]`

| Clé | Défaut | Rôle |
|---|---|---|
| `max_addresses_per_scan` | 1024 | Adresses par scan (1024 = un `/22`) |
| `max_ports_per_scan` | 65535 | Ports par scan |
| `max_probes_per_scan` | 50000 | Sondes par scan — borne le travail réel |
| `default_concurrency` | 256 | Appliquée si la requête n'en demande pas |
| `max_concurrency` | 1024 | Plafond non franchissable par une requête |
| `connect_timeout_ms` | 1000 | Délai par connexion |
| `connection_attempts_per_second` | 1000 | Limitation de débit |
| `max_concurrent_scans` | 2 | Scans simultanés |

La concurrence par défaut reste sous la limite habituelle de `ulimit -n` : chaque
connexion en cours occupe un descripteur de fichier.

### `[[scopes]]`

```toml
[[scopes]]
cidr = "192.168.50.0/24"
label = "Laboratoire Proxmox"
enabled = true
```

IPv4 et IPv6 sont acceptées, par exemple `fd00:1234::/64`. Une notation non
canonique — `192.168.1.42/24`, `2001:db8::1/64` — fait échouer le chargement
plutôt que d'être corrigée en silence.

Chaque famille doit être déclarée explicitement : un périmètre IPv4 n'autorise
jamais une cible IPv6, et réciproquement.

## Variables d'environnement

Trois clés sont surchargeables, pour les déploiements en conteneur :

| Variable | Équivalent |
|---|---|
| `RECONFORGE__SERVER__LISTEN` | `server.listen` |
| `RECONFORGE__SERVER__TOKEN` | `server.token` |
| `RECONFORGE__STORAGE__PATH` | `storage.path` |

Tout le reste passe par le fichier, qui se relit et se versionne.

`RUST_LOG` contrôle la journalisation : `info` par défaut, `debug` pour le détail.

## Erreurs de configuration

Une clé inconnue fait échouer le démarrage. Une faute de frappe dans un réglage
de sécurité passerait sinon inaperçue.
