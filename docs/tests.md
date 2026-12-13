# Tests

## Commandes

```bash
cargo fmt --all -- --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

```bash
cargo audit
```

```bash
pnpm --dir frontend check && pnpm --dir frontend lint && pnpm --dir frontend test
```

Les tests de bout en bout exigent le binaire compilé avec son frontend :

```bash
pnpm --dir frontend build && cargo build -p recon-api --features embed-ui
```

```bash
pnpm --dir frontend test:e2e
```

Sous Windows sur ce poste, la cible Rust disponible est GNU. Les commandes
Rust ci-dessus doivent être remplacées par :

```powershell
$env:SQLX_OFFLINE = 'true'
rustup run 1.100.0-x86_64-pc-windows-gnu cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
rustup run 1.100.0-x86_64-pc-windows-gnu cargo test --workspace --target x86_64-pc-windows-gnu
pnpm --dir frontend build
rustup run 1.100.0-x86_64-pc-windows-gnu cargo build -p recon-api --features embed-ui --target x86_64-pc-windows-gnu
pnpm --dir frontend test:e2e
```

Le navigateur Edge peut être sélectionné avec
`PLAYWRIGHT_CHROMIUM_PATH` si Chromium de Playwright n'est pas installé.

## Répartition

| Niveau | Emplacement | Ce qu'il couvre |
|---|---|---|
| Unitaire `recon-core` | `crates/recon-core/src/` | CIDR, périmètres, ports, énumérations |
| Unitaire `recon-engine` | `crates/recon-engine/src/` | Classification des erreurs, limiteur de débit, bilans, plans |
| Intégration moteur | `crates/recon-engine/tests/` | Sondage contre de vrais sockets de boucle locale |
| Intégration persistance | `crates/recon-storage/tests/` | Vraies bases SQLite, réglages, historique, redémarrage |
| Unitaire API | `crates/recon-api/src/` | Configuration, traduction des erreurs |
| Intégration API | `crates/recon-api/tests/` | Routeur exercé sans ouvrir de port |
| Unitaire frontend | `frontend/src/` | Mise en forme, validation de formulaire |
| Bout en bout | `frontend/tests/` | Parcours complet contre le vrai binaire |

## Principes

**Tout se déroule sur la boucle locale.** Les tests du moteur ouvrent leurs
propres `TcpListener` : ils sont déterministes, n'émettent rien vers
l'extérieur, et s'exécutent en intégration continue sans accès réseau.

**Les propriétés priment sur les valeurs.** Un test vérifie que les prédicats
`is_terminal` et `is_active` partitionnent l'ensemble des états : l'ajout d'un
sixième état non classé le ferait échouer.

**Le temps est simulé.** Les tests du limiteur de débit utilisent le temps
simulé de Tokio : ils sont instantanés et indépendants de la charge machine.

**Les réglages sont vérifiés, pas déclarés.** Un test crée une référence
pendante et vérifie qu'elle est refusée — `PRAGMA foreign_keys` est désactivé
par défaut dans SQLite, et sans lui le schéma ne contraint rien.

**La persistance est vérifiée après fermeture.** Un test écrit, ferme
complètement la base, la rouvre et relit : la seule façon de vérifier la
durabilité réelle plutôt que le contenu d'un cache.

## Ce qui n'est pas couvert

**L'état `filtered` de bout en bout.** Le reproduire exigerait un filtre réseau,
donc les privilèges que le moteur se refuse à demander. La traduction des
erreurs système est vérifiée unitairement ; le comportement réel devra être
confirmé sur le laboratoire, face à un vrai pare-feu.

**La borne de concurrence à l'exécution.** Le noyau achève la poignée de main
même lorsque le serveur n'accepte pas encore la connexion : la concurrence n'est
pas observable de l'extérieur. Elle repose sur `buffer_unordered`, et la valeur
retenue est validée à la construction du plan.

**Le comportement réseau réel.** Le proxy du conteneur de développement
intercepte les connexions sortantes : des adresses de documentation non routables
y répondent comme si elles acceptaient les connexions. Aucun test ne peut donc
s'appuyer sur une adresse externe depuis cet environnement. La validation face à
un réseau réel se fait sur le laboratoire.
