# Sécurité

## Refus par défaut

Sans fichier de configuration, **aucun périmètre n'est autorisé** et toute cible
est refusée. Le serveur consigne un avertissement au démarrage.

Fournir une valeur commode par défaut — la boucle locale, par exemple — ferait
dépendre la sécurité de l'outil d'un oubli de configuration. Un test vérifie
cette propriété, et un autre vérifie qu'une politique dont tous les périmètres
sont désactivés est aussi fermée qu'une politique vide.

## Inclusion totale exigée

Une cible n'est autorisée que si elle tient **entièrement** dans un périmètre.
Le recouvrement partiel est refusé : sans cette règle, déclarer
`192.168.50.0/24` suffirait à faire passer `192.168.0.0/16` au prétexte que les
deux se recoupent. Un test vérifie qu'un débordement d'une seule adresse est
refusé.

## Périmètres en lecture seule

Les périmètres proviennent uniquement du fichier de configuration. **Aucun point
d'entrée de l'API ne les crée, ne les modifie ni ne les supprime.** Changer ce
que ReconForge a le droit de sonder exige un accès au système de fichiers du
serveur : c'est une action d'administration, pas une action d'interface.

## Analyse d'adresses stricte

L'analyseur de la bibliothèque standard Rust refuse les formes octales,
hexadécimales et abrégées acceptées historiquement par `inet_aton`. C'est
important : `010.0.0.1` vaudrait `8.0.0.1` en octal, ce qui permettrait de
contourner une liste d'autorisation. Un test verrouille ce comportement.

De même, une notation CIDR dont des bits hôte sont positionnés — `192.168.1.42/24`
— est **refusée** plutôt que corrigée en silence. L'accepter en l'élargissant à
`192.168.1.0/24` ferait scanner 256 machines là où l'utilisateur en visait
peut-être une seule.

## Les familles d'adressage ne se traversent pas

Un périmètre IPv4 n'autorise jamais une cible IPv6, et réciproquement. Déclarer
`0.0.0.0/0` n'ouvre donc pas l'IPv6, ce qui évite qu'une politique large sur
une famille élargisse silencieusement l'autre.

## Écoute et authentification

- Écoute sur `127.0.0.1` par défaut. L'accès à la boucle locale suppose déjà un
  accès à la machine.
- Sur toute autre interface, un jeton devient **obligatoire** : le serveur
  refuse de démarrer sans lui. Un jeton vide ou fait d'espaces est traité comme
  absent.
- Dès qu'un jeton est configuré, toutes les routes `/api/v1` le demandent, y
  compris `/health`, même sur la boucle locale. L'interface permet de saisir
  le jeton pour les requêtes REST, l'export CSV et le flux SSE. Il est conservé
  dans `sessionStorage` pour l'onglet courant et peut être effacé avec le bouton
  **Effacer le jeton**.
- Le jeton est comparé **en temps constant**. L'opérateur `==` s'arrête au
  premier octet différent, ce qui laisse deviner un secret octet par octet en
  mesurant la durée. La comparaison retenue ne dépend que de la longueur, qui
  n'est pas secrète.

## CORS

En production, le frontend est servi par le même serveur que l'API : même
origine, donc **aucune couche CORS n'existe**. En développement, Vite relaie
`/api` vers le backend, ce qui préserve la même origine côté navigateur. Il n'y
a donc aucune liste d'origines à régler, et aucune à mal régler.

## Injection

**Aucun processus externe n'est lancé.** `nmap`, `ping`, `arp` ne sont jamais
invoqués, et la lecture du cache de voisinage se fait par lecture de fichier.
Le risque d'injection de commandes n'est pas atténué : il est structurellement
absent.

Toutes les requêtes SQL utilisent des paramètres pour les valeurs externes. La
plupart sont vérifiées à la compilation contre le schéma réel par SQLx. Les
requêtes d'agrégation des derniers états de ports emploient `query_as` avec un
texte SQL constant et sont vérifiées par les tests d'intégration. Aucun champ
reçu de l'API n'est concaténé dans une requête SQL.

## Erreurs

Les erreurs internes ne sont **jamais** exposées telles quelles. Elles sont
traduites vers un ensemble fini de codes publics, et leur message d'origine part
dans la journalisation. Sans cette séparation, un message SQLite livrerait un
fragment de requête ou un chemin de fichier à quiconque interroge l'API. Un test
vérifie qu'un message interne contenant un nom de table et un chemin ne ressort
pas dans la réponse.

Un refus de périmètre est un `403`, pas un `400` : c'est une interdiction, pas
une faute de syntaxe. Une cible trop grande est un `413`, distinct — les deux
appellent des corrections opposées.

## Privilèges

ReconForge n'exige **aucun privilège**. Le moteur n'utilise que des sockets TCP
ordinaires. L'image Docker s'exécute sous un utilisateur non privilégié, en
système de fichiers en lecture seule, avec toutes les capacités retirées et sans
mode privilégié.

Le code `unsafe` est interdit au niveau du workspace par `unsafe_code = "forbid"`,
que nul `#[allow]` local ne peut lever : y déroger exige de modifier le manifeste,
ce qui est visible dans le diff.

## Limitation du volume

- Taille de page plafonnée à 200 : sans cela, `per_page=1000000` épuiserait la
  mémoire depuis une simple requête `GET`.
- Nombre d'adresses, de ports, de sondes et de scans simultanés tous bornés
  côté serveur. Un nouveau scan reçoit immédiatement HTTP 429 si tous les
  créneaux sont occupés, sans tâche en attente ajoutée à la base.

## Export CSV et injection de formules

Un champ exporté commençant par `=`, `+`, `-` ou `@` est préfixé d'une
apostrophe. Sans cela, un tableur l'interpréterait comme une formule : une
bannière de service malveillante deviendrait du code exécuté à l'ouverture du
fichier. Les séparateurs et guillemets sont par ailleurs échappés selon la
RFC 4180.

## Ce que ReconForge ne fera pas

Aucune exploitation, aucune furtivité, aucun contournement de protection. Le
scan TCP Connect est visible par construction.

**Et une précision sur la passivité** : ReconForge n'émet aucune charge utile
applicative, à une exception près. L'inspection TLS, lorsqu'elle est activée,
émet un `ClientHello` — une négociation TLS l'exige. Elle est désactivée par
défaut pour cette raison.
