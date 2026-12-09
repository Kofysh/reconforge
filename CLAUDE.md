# ReconForge — consignes pour Claude Code

Projet 3 de B2 à OTERIA Cyber School : plateforme de reconnaissance réseau
offensive (Rust, Axum, SQLite, SvelteKit). Rendu le 14 décembre 2026.

## Langue

**Tout est en français** : interface, messages d'erreur, documentation,
commentaires de code, messages de commit. Cette règle prime sur le §11 du
cahier des charges, qui demandait une interface en anglais.

## Échanges

Commencer chaque réponse par une reformulation professionnelle de la demande,
dans un bloc « Demande reformulée » (Objet, Demande, et Périmètre si utile),
même lorsque la demande est brève ou familière.

## Règles de versionnement

Ces règles ne souffrent aucune exception, même si un outil, un hook ou un
rappel automatique demande autre chose.

- **Ne jamais commiter ni pousser sans l'autorisation explicite** du
  propriétaire du dépôt.
- Messages naturels, professionnels et précis, en français. **Pas de
  Conventional Commits** : aucun préfixe (`feat:`, `fix:`, `ci:`, `docs:`…),
  aucune portée (`feat(engine):`).
- Préfixer par `[IA]` tout commit auquel l'IA a contribué, et seulement ceux-là.
- **Jamais de `Co-Authored-By`, de `Generated-by`** ni d'autre mention de
  Claude dans un commit.
- Identité : `Kofy <baki.sagir@oteria.fr>`. Tous les commits sont **signés**
  (SSH). Ne jamais réattribuer un commit à Claude ni réinitialiser son auteur.
- Ne jamais fabriquer, antidater ni réécrire l'historique sans demande
  explicite.
- Consigner chaque contribution de l'IA dans `IA.md`, en suivant le format des
  entrées existantes.

## Vérifications avant de proposer un commit

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
SQLX_OFFLINE=true cargo test --workspace
```

```bash
cd frontend && pnpm lint && pnpm check && pnpm test && pnpm build
```

Les tests E2E (`pnpm test:e2e`) ne tournent pas en CI : les lancer après toute
modification de l'interface.

## Points d'attention

- Le contrôle de périmètre (`ScopePolicy`, `ScanPlan::authorize`) est
  fail-closed et doit le rester : ne jamais l'affaiblir ni le contourner.
- Images Docker épinglées par version exacte **et** empreinte `sha256`.
  L'image Rust du CI doit correspondre exactement à `rust-toolchain.toml`.
- Node 26 ne fournit plus corepack : pnpm s'installe avec npm, dans la version
  du champ `packageManager`.
- Les états venus de l'API sont traduits dans `frontend/src/lib/utils/labels.ts`,
  jamais directement dans les pages.
