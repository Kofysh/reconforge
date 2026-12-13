# Limites connues

Toutes assumées et documentées, aucune masquée.

## Portée du moteur

**IPv6 vérifié seulement sur la boucle locale.** Les deux familles sont prises
en charge de bout en bout : type d'adresse unifié, périmètres, moteur, base,
API et interface. Un scan TCP réel sur `::1` a été validé sous Windows, avec
un service local. Le comportement sur un réseau IPv6 routé reste à confirmer
dans le laboratoire autorisé.

**Un périmètre d'une famille n'autorise jamais l'autre.** C'est voulu : déclarer
`::/0` n'ouvre pas l'IPv4, et réciproquement. Chaque famille doit être déclarée
explicitement.

**Découverte par sondes TCP, puis ICMP si le TCP est muet.** Une machine
allumée mais n'écoutant sur aucun des ports sondés reçoit une sonde Echo. Une
réponse la fait passer à *répond*. Une absence de réponse la laisse *sans
réponse*, jamais *éteinte*. Si le système refuse la sonde, l'état est
*indisponible* : ce n'est pas un silence de la cible. Sous Windows, l'Echo
IPv6 n'est pas émis. Une machine déjà prouvée par un port ouvert ou fermé n'est
pas sondée en ICMP.

**Adresses MAC rarement disponibles.** Sur Linux, elles sont lues dans le cache
de voisinage du noyau. Sous Windows, `SendARP` interroge le segment local
lorsqu'il n'y figure pas encore. Au-delà d'un routeur, les deux chemins
échouent. Dans les faits, le champ est le plus souvent vide.

**Système d'exploitation lu, pas deviné.** Seul le texte d'une bannière
observée peut nommer un système dans le parcours actuel. Un certificat TLS
est stocké séparément. Une empreinte de pile TCP
exigerait des sockets bruts. OpenSSH sans nom de distribution ne produit rien,
et un numéro de port ne produit rien non plus.

**Catalogue CVE incomplet et figé.** Il ne couvre que quelques versions
observées, embarquées pour fonctionner sans Internet. Une correspondance
décrit l'impact public, pas un mode opératoire. Une absence n'est pas un
blanc-seing.

**Anciens avis CVE sans provenance de scan.** La migration conserve les lignes
historiques de `cve_matches`, mais elles ne peuvent pas être rattachées avec
certitude au dernier bilan. Elles ne sont plus présentées comme actuelles ;
un nouveau scan renseignera les avis du bilan courant dans
`cve_observations`.

**Identification de services limitée aux protocoles bavards.** Seuls les
services qui parlent en premier — SSH, SMTP, FTP, POP3, IMAP, MySQL — sont
réellement identifiés. HTTP, Redis, PostgreSQL et beaucoup d'autres attendent
que le client parle : ReconForge ne dira d'eux que ce que leur numéro de port
suggère, et le marquera `assumed`. C'est le prix d'une lecture strictement
passive, et c'est assumé.

**Noms d'hôtes rarement disponibles.** La résolution inverse exige un
enregistrement PTR, que la plupart des réseaux de laboratoire ne publient pas.

**Registre OUI partiel.** Un constructeur non identifié ne signifie pas qu'il
est inconnu, seulement qu'il n'est pas dans la table embarquée.

**Quelques étapes émettent.** Le TCP connect achève une poignée de main. L'ICMP
Echo n'est envoyé que si le TCP n'a rien prouvé. Sous Windows, `SendARP` peut
émettre une requête sur le segment local. L'inspection TLS envoie un
`ClientHello` et reste désactivée par défaut. Aucune de ces étapes ne forge
de paquet hors des API du système.

**Pas de trame ARP forgée, pas d'empreinte TCP brute.** La résolution matérielle
passe par le système, et seulement sur le segment local. Le détail est dans
[moteur-reseau.md](moteur-reseau.md).

**Scan visible.** Le TCP Connect achève la poignée de main et apparaît dans les
journaux de la cible. C'est un choix, pas un défaut.

## Cartographie

Un scan TCP connect ne révèle **aucun lien physique** entre machines. La carte
est un regroupement logique par périmètre autorisé, et le dit à l'écran.

**Visibilité fondée sur le dernier bilan.** Un appareil n'apparaît dans les
vues principales que si son dernier scan a trouvé au moins un port ouvert.
Un scan partiel portant sur un autre port peut le masquer sans avoir retesté
un ancien port ouvert. Les observations précédentes restent consultables ;
comparer des vues dans le temps demande de garder la même liste de ports.

## Persistance

**Croissance non bornée.** Les observations ne sont jamais purgées. Un scan de
`/24` sur cent ports produit environ 25 000 sondes, dont seuls les ports ouverts
sont enregistrés individuellement. Aucune purge automatique n'est implémentée.

**Écrivain unique.** Toutes les écritures passent par une tâche. C'est ce qui
évite les `SQLITE_BUSY`, mais cela borne le débit d'écriture.

## Interface

**Comparaison limitée à deux scans.** Pas de vue d'évolution sur plusieurs
scans successifs.

**Résultats en direct non rejoués.** Les ports découverts affichés sur la page
de détail d'un scan proviennent du flux SSE : fermer puis rouvrir la page les
fait disparaître de cette liste. Les observations restent dans la base et dans
l'API, même quand l'interface masque les machines sans port ouvert.

**Pas de graphique d'évolution historique.** Il exigerait plusieurs semaines de
données pour être lisible.

**Chargement intégral de l'inventaire dans l'interface.** L'interface parcourt
les pages de l'API, puis filtre les machines sans port ouvert côté navigateur.
Au-delà de quelques milliers d'actifs, un filtrage et une pagination côté
serveur seraient préférables.

**Historique chargé par pages côté navigateur.** L'API applique `page` et
`per_page` (plafond 200) aux scans et aux actifs. Pour présenter tout
l'historique, l'interface récupère successivement les pages de scans. Sur une
base très volumineuse, une pagination visible dans l'interface serait plus
économe.

## Déploiement

**Un seul jeton partagé.** Pas de comptes, pas de rôles. Suffisant pour un outil
destiné à une machine d'audit, insuffisant pour un usage multi-utilisateurs.

**Pas de TLS natif.** À placer derrière un proxy inverse pour un accès distant.

**Déploiement Docker avec un jeton partagé.** Compose exige
`RECONFORGE_TOKEN` et expose le service uniquement sur la boucle locale de
l'hôte. L'interface demande ce jeton pour les appels API. Pour un accès distant,
un proxy inverse avec TLS et une gestion adaptée du secret restent nécessaires.
Le lancement natif Windows et le conteneur Docker ont été vérifiés sur la
boucle locale de ce poste ; le réseau du laboratoire reste à valider.

## Environnement de développement

Le proxy du conteneur de développement intercepte les connexions sortantes :
`203.0.113.1` et `198.51.100.7`, adresses de documentation non routables, y
répondent comme si elles acceptaient les connexions. Tous les tests du moteur
utilisent donc exclusivement la boucle locale, et la validation réseau réelle se
fait sur le laboratoire.
