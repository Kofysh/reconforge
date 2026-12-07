# Moteur de reconnaissance

## Méthode retenue : TCP Connect

Le moteur laisse le système achever la poignée de main à trois temps. C'est la
technique la plus bruyante qui soit — elle apparaît dans les journaux de la
cible — et c'est un choix assumé pour un outil d'audit autorisé. Aucun paquet
n'est forgé, aucun privilège n'est requis.

Conséquence directe : **ReconForge ne propose aucune fonctionnalité de
furtivité**. Ce n'est pas une limite à contourner, c'est une position.

## Les quatre états de port

Chaque état correspond à un signal distinct de la pile réseau. Aucun n'est
déduit d'un autre.

| Signal système | État | Ce qu'il prouve |
|---|---|---|
| Connexion établie | `open` | Le port accepte les connexions |
| `ECONNREFUSED`, `ECONNRESET` | `closed` | Rien n'écoute, mais l'hôte est là |
| Délai expiré, `ETIMEDOUT` | `filtered` | **Indéterminé** — filtrage ou lenteur |
| `EHOSTUNREACH`, `ENETUNREACH` | `unreachable` | Le réseau déclare l'hôte injoignable |

Tout autre code d'erreur est rapporté comme **échec local**, par un événement
distinct, et jamais rangé par défaut dans « filtré ». Un épuisement de
descripteurs de fichiers n'apprend rien sur la cible : le déclarer « filtré »
inventerait une observation.

## Ce que le moteur refuse de conclure

Une machine qui ne répond sur aucun port sondé est rapportée `unresponsive`,
**jamais** « éteinte ». Elle peut être filtrée, lente, ou simplement n'écouter
sur aucun des ports choisis.

À l'inverse, un refus explicite prouve la présence de la machine autant qu'un
port ouvert : les deux supposent une réponse. `PortTally::reachability()`
conclut donc `responsive` dès qu'un port est `open` **ou** `closed`.

## Concurrence

Les sondes sont produites par un flux paresseux consommé par
`buffer_unordered`. Ce choix n'est pas cosmétique : contrairement à un `JoinSet`
alimenté en boucle, `buffer_unordered` exerce une contre-pression naturelle, en
ne créant une sonde que lorsqu'une place se libère.

Un `/24` sur cent ports représente 25 600 sondes. Les créer toutes avant que la
première n'aboutisse saturerait la mémoire et les descripteurs de fichiers.

Les adresses sont parcourues l'une après l'autre, tous ports confondus. Cet
ordre concentre la charge sur une machine à la fois, mais permet de publier son
bilan dès qu'elle est terminée et borne le nombre de machines suivies en mémoire.

## Limitation de débit

Chaque autorisation réserve un créneau, et l'appelant attend jusqu'à ce créneau.
Le débit moyen ne dépasse jamais la valeur configurée, et **aucune rafale n'est
possible au démarrage** — contrairement à un seau à jetons classique, qui
accorderait d'emblée un seau plein. Une période d'inactivité ne crée aucun
crédit de rattrapage.

L'unité est la **tentative de connexion par seconde**, et non le paquet par
seconde : une tentative TCP produit un nombre de paquets variable selon son issue.

## Annulation

Un `CancellationToken` est propagé jusqu'à chaque sonde, consommé par un
`tokio::select!` biaisé vers l'annulation. À la première sonde annulée, le scan
s'arrête.

Les observations déjà publiées restent valides, et les ports découverts d'une
machine dont le bilan n'est jamais arrivé sont tout de même écrits : une
annulation ne détruit pas ce qui a été découvert.

## Volume d'événements

Seuls les ports **ouverts** font l'objet d'un événement individuel. Les ports
fermés, filtrés ou injoignables sont comptabilisés dans le bilan de machine.
Sans cela, un `/24` sur cent ports produirait plus de vingt mille événements,
dont l'immense majorité sans valeur pour l'inventaire. L'information n'est pas
perdue, elle est agrégée.

La progression est émise par paliers d'un centième du travail, et non à chaque
sonde.

## Plafonds

Imposés par le serveur et non franchissables par une requête :

- nombre d'adresses par scan ;
- nombre de sondes par scan — borne le travail réel, là où la limite d'adresses
  ne borne que la taille de la cible ;
- concurrence maximale — chaque connexion en cours occupe un descripteur de
  fichier, et dépasser `ulimit -n` ferait échouer des sondes pour une raison
  locale ;
- scans simultanés.

## Familles d'adressage

IPv4 et IPv6 sont traitées par un type unique, `IpCidr`, en arithmétique
`u128` : une adresse IPv6 *est* un entier 128 bits, et une IPv4 s'y loge sans
perte. Une seule implémentation, donc, au lieu de deux à maintenir en parallèle.

La famille reste portée par l'adresse, et **aucune opération ne traverse les
familles** : un périmètre IPv4 n'autorise jamais une cible IPv6, même si leurs
représentations entières coïncidaient.

Le masque réseau est calculé dans la largeur de la famille, et non dans celle
du `u128` qui la porte — une IPv4 occupe les 32 bits de poids faible, et
décaler depuis le sommet produirait un masque nul. Un test parcourt les 160
préfixes possibles des deux familles pour verrouiller ce point.

Le nombre d'adresses est compté en `u128`, saturé à son maximum : un `::/0`
couvre 2¹²⁸ adresses, soit exactement une de trop pour un `u128`. Les plafonds
du moteur étant très inférieurs, cette saturation ne fausse aucune décision.

## Identification des services

### Lecture strictement passive

ReconForge **n'émet aucune charge utile**. Il écoute ce que le service annonce
de lui-même après l'établissement de la connexion. SSH, SMTP, FTP, POP3, IMAP
et MySQL parlent en premier et se livrent ainsi ; HTTP attend le client et ne
dira rien, ce qui est le comportement attendu.

Envoyer une requête applicative pour faire parler un service relèverait de
l'identification approfondie. Un test vérifie qu'aucun octet n'est transmis au
service sondé.

La lecture est plafonnée à 512 octets et à un délai court : un service bavard
ou malveillant ne doit pouvoir ni retenir la sonde, ni remplir la mémoire. Les
caractères de contrôle sont neutralisés dans l'extrait conservé, pour qu'un
affichage ou une journalisation ne puisse porter de séquence d'échappement.

### Supposé contre observé

| Source | Confiance | Origine |
|---|---|---|
| `port_guess` | `assumed` | Le seul numéro de port. Le 22 est *habituellement* SSH |
| `banner` | `observed` | Des données que le service a lui-même envoyées |
| `tls` | `observed` | La négociation TLS |

La confiance n'est jamais stockée indépendamment : elle est dérivée de la
source, de sorte qu'une déduction ne puisse pas être enregistrée comme une
observation. Le compteur « services identifiés » du tableau de bord ne compte
que les attributions `observed`.

Lorsqu'une bannière arrive sans pouvoir être identifiée, le service est nommé
`unknown` : quelque chose a bien parlé — c'est une observation — mais prétendre
savoir quoi serait une invention.

## Résolution inverse des noms d'hôtes

Menée **après** les sondes, uniquement pour les machines ayant effectivement
répondu, et en parallèle avec une concurrence modeste. Une requête DNS lente
ne doit ni allonger le scan, ni retarder la publication des ports découverts.

Le DNS ne sait pas interroger une adresse : il faut lui demander un nom. La
convention consiste à retourner l'adresse sous un domaine spécial — les quatre
octets sous `in-addr.arpa` en IPv4, les trente-deux quartets sous `ip6.arpa` en
IPv6. ReconForge construit ce nom lui-même, et deux tests en verrouillent
l'ordre : une inversion interrogerait une tout autre adresse.

L'absence de nom est un résultat normal, pas une erreur.

## Adresses MAC

Lues dans le cache de voisinage du noyau — `/proc/net/arp` — et non par une
requête ARP, qui exigerait `CAP_NET_RAW`. Le noyau a déjà rempli ce cache en
contactant les machines : le lire n'émet aucun paquet et n'exige aucun
privilège.

Conséquences, toutes documentées : seules les machines du **même segment de
niveau 2** y figurent, seules les machines **récemment contactées** y
subsistent, et le fichier ne couvre qu'IPv4. Dans les faits, l'adresse MAC est
le plus souvent absente, et son absence n'est jamais rapportée comme une
erreur.

Le constructeur est déduit des trois premiers octets, via un sous-ensemble du
registre OUI de l'IEEE. Le registre complet compte plus de trente mille entrées
et pèse plusieurs mégaoctets : l'embarquer gonflerait l'exécutable, le
télécharger exigerait un accès réseau à la compilation. Un préfixe absent n'est
donc pas identifié, et l'adresse reste affichée telle quelle.

## Certificats TLS — la seule exception à la passivité

Partout ailleurs, ReconForge se contente d'écouter. **L'inspection TLS fait
exception, et ce n'est pas un choix** : une négociation TLS exige par nature
que le client parle en premier. L'activer, c'est accepter d'émettre un
`ClientHello` vers les ports concernés.

Elle est donc **désactivée par défaut**, pour que le comportement par défaut
reste strictement passif, et la documentation le dit plutôt que de laisser
croire que ReconForge reste muet en toutes circonstances.

Le vérificateur de certificats accepte tout : auto-signé, expiré, nom
incorrect. C'est voulu. Le but est d'**observer** ce que la cible présente, pas
de s'y connecter en confiance — et un laboratoire est précisément peuplé de
certificats auto-signés, que refuser reviendrait à ne rien voir. Aucune donnée
n'est échangée au-delà de la poignée de main.

L'analyse du message `Certificate` à la main aurait évité une dépendance, mais
TLS 1.3 le **chiffre** : la méthode n'aurait fonctionné qu'avec TLS 1.2, que
les serveurs modernes évitent.

## Comparaison de scans

Deux scans sont comparés sur leurs observations : nouveaux actifs, actifs non
revus, ports nouvellement ouverts, ports qui ne le sont plus, et changements
d'identification de service.

Le vocabulaire est prudent à dessein. Un actif présent dans la référence et
absent du scan courant n'a pas « disparu » : il n'a **pas été revu**. Il peut
être éteint, filtré, hors du périmètre comparé, ou n'avoir répondu sur aucun
des ports sondés cette fois-ci.

Seules les identifications **observées** sont comparées : un changement de
déduction d'après le port n'aurait aucun sens, la table des services usuels ne
variant pas d'un scan à l'autre.

## Ce qui n'est pas implémenté, et pourquoi

**Découverte ICMP.** Un socket `SOCK_DGRAM` avec `IPPROTO_ICMP` permettrait de
sonder sans privilège, mais seulement si `net.ipv4.ping_group_range` inclut le
groupe du processus. Il est désactivé sur l'environnement de développement, où
la fonctionnalité ne pourrait donc être testée d'aucune façon. Livrer du code
réseau non testé serait pire que de ne pas le livrer.

**Découverte ARP active.** Exige `CAP_NET_RAW`, que ReconForge se refuse à
demander. La lecture du cache de voisinage couvre le même besoin sans
privilège, au prix d'une portée moindre.

**Identification du système d'exploitation.** Les méthodes sérieuses reposent
sur des particularités de la pile TCP — TTL initial, taille de fenêtre, options
— qui ne sont observables qu'avec des sockets bruts. Depuis un socket TCP
ordinaire, on ne peut que deviner, et ReconForge ne devine pas.

**Corrélation CVE.** Exigerait une source de données externe : le flux NVD pèse
plusieurs centaines de mégaoctets et doit être tenu à jour. L'embarquer figerait
l'information, et la télécharger supposerait un accès Internet depuis un réseau
isolé par construction. L'identification de version produite par la lecture de
bannières est en revanche la donnée d'entrée exacte d'un tel rapprochement, à
faire avec un outil dédié.
