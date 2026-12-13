# Utilisation

## Avant tout

ReconForge ne sonde que les périmètres déclarés dans sa configuration. Scanner
une infrastructure sans autorisation est illégal dans la plupart des juridictions.

## Interface

Cinq sections, accessibles depuis la barre latérale.

**Overview** — compteurs issus des observations réellement collectées, derniers
scans, ports ouverts les plus répandus. Un compteur à zéro signifie zéro, jamais
« non mesuré » : « Services » ne compte que les identifications lues dans une
bannière. Une déduction d'après le numéro de port n'y entre pas.

**Scans** — création, historique, recherche, filtre par état, progression en
direct. Les périmètres autorisés sont proposés en un clic.

**Scan Details** — état, périmètre, horodatages, durée, progression, et ports
ouverts découverts au fil du scan. La progression arrive par Server-Sent Events
tant que le scan tourne.

**Assets** — inventaire trié par adresse, avec tri et filtre. Les adresses sont
classées numériquement : `.9` avant `.10`.

**Asset Details** — identité, système nommé par une bannière, sonde ICMP
lorsqu'elle a eu lieu, ports observés avec leur état et leur latence, avis du
catalogue embarqué. Les services déduits d'un numéro de port portent un badge
`supposé`. Un avis décrit l'impact d'une version lue : ce n'est pas un mode
opératoire, et le catalogue est incomplet.

**Network Map** — regroupement **logique** par périmètre autorisé. Un scan TCP
connect ne révèle aucun lien entre machines ; aucun n'est dessiné.

**Settings** — périmètres et plafonds, en lecture seule.

## Ligne de commande

```bash
curl http://127.0.0.1:8080/api/v1/health
```

```bash
curl -X POST http://127.0.0.1:8080/api/v1/scans -H 'Content-Type: application/json' -d '{"target":"192.168.50.0/24","ports":"22,80,443"}'
```

```bash
curl -N http://127.0.0.1:8080/api/v1/scans/<identifiant>/events
```

```bash
curl http://127.0.0.1:8080/api/v1/assets
```

## Lire les résultats sans se tromper

| Affichage | Signification |
|---|---|
| `Open` | La connexion a abouti |
| `Closed` | L'hôte a refusé explicitement — il est donc présent |
| `Filtered` | **Aucune réponse. Indéterminé**, ni ouvert ni fermé |
| `Unreachable` | Le réseau déclare l'hôte injoignable |
| `No response` | La machine n'a répondu sur aucun port sondé. Elle n'est **pas** déclarée éteinte |

La distinction entre `Closed` et `Filtered` est la plus importante : la première
est une réponse, la seconde une absence de réponse.

## Annuler un scan

Le bouton *Cancel* n'apparaît que sur un scan en cours. Les observations déjà
collectées sont conservées.

## Après un redémarrage

Les scans restés en cours sont clôturés en `failed`, avec la mention
`interrupted`. Les actifs, ports et historiques sont intacts.
