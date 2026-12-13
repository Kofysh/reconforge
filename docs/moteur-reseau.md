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

Sur Linux, lues dans le cache de voisinage du noyau — `/proc/net/arp` — et non
par une trame forgée, qui exigerait `CAP_NET_RAW`. Le noyau a déjà rempli ce
cache en contactant les machines : le lire n'émet aucun paquet et n'exige aucun
privilège.

Sous Windows, si l'adresse n'est pas déjà connue, `SendARP` demande au système
la correspondance IPv4 du segment local. Ce n'est pas un socket brut, et
l'appel échoue dès que la cible n'est pas sur le lien.

Conséquences, toutes documentées : seules les machines du **même segment de
niveau 2** peuvent répondre, seules les machines **déjà contactées ou
joignables sur le lien** y figurent, et IPv6 n'est pas couvert. Dans les faits,
l'adresse MAC est le plus souvent absente, et son absence n'est jamais
rapportée comme une erreur.

Le constructeur est déduit des trois premiers octets, via un sous-ensemble du
registre OUI de l'IEEE. Le registre complet compte plus de trente mille entrées
et pèse plusieurs mégaoctets : l'embarquer gonflerait l'exécutable, le
télécharger exigerait un accès réseau à la compilation. Un préfixe absent n'est
donc pas identifié, et l'adresse reste affichée telle quelle.

## Certificats TLS

La lecture de bannière se contente d'écouter. **L'inspection TLS parle en
premier**, et ce n'est pas un choix : une négociation exige un `ClientHello`.
L'activer, c'est accepter d'émettre vers les ports concernés.

Elle est donc **désactivée par défaut**. Le scan par défaut reste un TCP
connect, plus une sonde ICMP lorsque aucun port n'a prouvé la présence de la
machine. Il n'envoie pas de `ClientHello`.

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

## ICMP, système d'exploitation, avis publics

**ICMP.** Une seconde passe ne concerne que les machines dont le bilan TCP est
*sans réponse* : aucun port ouvert, fermé ou injoignable. Une réponse Echo les
fait passer à *répond*, sans modifier le décompte des ports. Une absence de
réponse ne prouve pas qu'elles sont éteintes. Si le système refuse la sonde,
l'état est *indisponible*.

Sous Linux, la sonde est un socket `SOCK_DGRAM` / `IPPROTO_ICMP`, qui exige que
`net.ipv4.ping_group_range` inclue le groupe du processus. Sous Windows, IPv4
passe par `IcmpSendEcho`. L'Echo IPv6 n'y est pas émis et reste *indisponible*.
Aucun processus `ping` n'est lancé.

**Système d'exploitation.** ReconForge ne lit pas le TTL, la fenêtre ni les
options TCP : cela exigerait des sockets bruts, et le reste serait une
devinette. Le seul signal admis dans le parcours actuel est le texte d'une
bannière observée. Le certificat TLS est enregistré séparément et ne nourrit
pas cet indice. « Ubuntu » l'emporte sur « Linux ». OpenSSH sans nom de
distribution ne produit rien : il tourne partout. Un numéro de port ne nomme
jamais un système.

**Avis publics.** Un catalogue court est embarqué, pour qu'un réseau isolé
puisse s'en servir sans télécharger le flux NVD. Il est incomplet et figé. Il
n'est consulté que pour un produit et une version **lus**, jamais pour une
déduction d'après le port. Les textes décrivent l'impact — par exemple
OpenSSH 8.5p1 inclus à 9.8p1 exclu pour CVE-2024-6387, ou vsftpd 2.3.4 pour
CVE-2011-2523. Ils ne décrivent pas comment exploiter l'avis. Une absence de
correspondance ne signifie pas que le logiciel est sain.

## Ce qui reste hors de portée

**Trame ARP forgée.** `CAP_NET_RAW` n'est pas demandé. La lecture du cache, et
`SendARP` sur le segment local sous Windows, couvrent le même besoin à portée
moindre.

**Empreinte de pile TCP.** Toujours exclue : sans socket brut, elle serait une
devinette.

**Catalogue CVE complet.** Le flux NVD pèse plusieurs centaines de mégaoctets
et doit être tenu à jour. Le télécharger supposerait un accès Internet depuis
un réseau isolé par construction. Le catalogue embarqué est un rapprochement
local, pas un substitut de la NVD.
