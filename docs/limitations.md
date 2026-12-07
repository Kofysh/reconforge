# Limites connues

Toutes assumées et documentées, aucune masquée.

## Portée du moteur

**IPv6 non vérifié sur le réseau.** Les deux familles sont prises en charge de
bout en bout : type d'adresse unifié, périmètres, moteur, base, API et
interface. Mais l'environnement de développement n'a aucune pile IPv6, si bien
que seuls l'autorisation, la planification, la persistance et le tri ont pu
être testés. Un scan IPv6 réel reste à confirmer en laboratoire.

**Un périmètre d'une famille n'autorise jamais l'autre.** C'est voulu : déclarer
`::/0` n'ouvre pas l'IPv4, et réciproquement. Chaque famille doit être déclarée
explicitement.

**Découverte par sondes TCP.** Une machine allumée mais n'écoutant sur aucun des
ports sondés est signalée *sans réponse*, jamais *éteinte*. Sans privilège, ni
ARP ni ICMP ne sont disponibles.

**Adresses MAC rarement disponibles.** Elles sont lues dans le cache de
voisinage du noyau, donc seulement pour les machines du même segment de niveau 2
que le scanner. Dans les faits, le champ est le plus souvent vide.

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

**Inspection TLS non passive.** C'est la seule étape qui émet quelque chose,
et elle est désactivée par défaut pour cette raison.

**Pas de découverte ICMP ni ARP active, pas d'identification de système
d'exploitation, pas de corrélation CVE.** Les raisons de chacun de ces choix
sont détaillées dans [moteur-reseau.md](moteur-reseau.md) ; aucune n'est un
oubli.

**Scan visible.** Le TCP Connect achève la poignée de main et apparaît dans les
journaux de la cible. C'est un choix, pas un défaut.

## Cartographie

Un scan TCP connect ne révèle **aucun lien physique** entre machines. La carte
est un regroupement logique par périmètre autorisé, et le dit à l'écran.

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
fait disparaître de cette liste. L'inventaire, lui, conserve tout.

**Pas de graphique d'évolution historique.** Il exigerait plusieurs semaines de
données pour être lisible.

**Pas de pagination côté serveur dans l'interface.** Les listes affichent la
première page. Au-delà de quelques centaines d'actifs, il faudra la câbler.

## Déploiement

**Un seul jeton partagé.** Pas de comptes, pas de rôles. Suffisant pour un outil
destiné à une machine d'audit, insuffisant pour un usage multi-utilisateurs.

**Pas de TLS natif.** À placer derrière un proxy inverse pour un accès distant.

## Environnement de développement

Le proxy du conteneur de développement intercepte les connexions sortantes :
`203.0.113.1` et `198.51.100.7`, adresses de documentation non routables, y
répondent comme si elles acceptaient les connexions. Tous les tests du moteur
utilisent donc exclusivement la boucle locale, et la validation réseau réelle se
fait sur le laboratoire.
