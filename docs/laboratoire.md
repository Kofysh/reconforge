# Laboratoire de validation

> **Ce document est un plan de validation, pas un compte rendu.**
> Les sections marquées *à compléter* le seront à partir d'exécutions réelles.
> Aucun résultat ne doit y être inscrit sans avoir été observé.

## Objectif

Confronter ReconForge à un réseau réel, ce que l'environnement de développement
ne permet pas : son proxy intercepte les connexions sortantes, et des adresses
non routables y répondent comme si elles acceptaient les connexions.

Trois comportements ne peuvent être validés qu'ici :

1. l'état `filtered` face à un vrai pare-feu qui rejette sans répondre ;
2. l'état `unreachable` face à une adresse réellement injoignable ;
3. la récupération d'adresses MAC sur un même segment de niveau 2.

## Architecture prévue

Réseau isolé sous Proxmox, sans route vers l'extérieur.

| Machine | Rôle | Services attendus |
|---|---|---|
| *à compléter* | Linux avec SSH | 22 |
| *à compléter* | Serveur web | 80, 443 |
| *à compléter* | Serveur DNS | 53 |
| *à compléter* | Base de données | *à compléter* |
| *à compléter* | Machine pare-feu, rejette sans répondre | aucun, pour valider `filtered` |
| *à compléter* | Adresse non attribuée | aucune, pour valider `unreachable` |

Plan d'adressage : *à compléter*

## Scénarios

### S1 — Découverte du périmètre

Déclarer le sous-réseau du laboratoire comme seul périmètre autorisé, scanner
l'ensemble sur un profil de ports restreint.

**Attendu :** chaque machine allumée apparaît en `responsive`, les adresses non
attribuées en `unresponsive` ou `unreachable`, aucune machine n'est déclarée
éteinte.

**Observé :** *à compléter*

### S2 — Exactitude des ports

Comparer les ports rapportés aux services réellement configurés sur chaque
machine.

**Attendu :** aucun faux positif. Un service arrêté passe de `open` à `closed`
entre deux scans.

**Observé :** *à compléter*

### S3 — État `filtered`

Scanner la machine dont le pare-feu rejette les paquets sans répondre.

**Attendu :** `filtered`, et non `closed`. C'est le scénario que les tests
automatisés ne couvrent pas.

**Observé :** *à compléter*

### S4 — Refus de périmètre

Tenter un scan sur une adresse hors du périmètre déclaré.

**Attendu :** `403 scope_violation`, aucun paquet émis vers la cible — à
vérifier par capture sur la machine qui scanne.

**Observé :** *à compléter*

### S5 — Comparaison avec Nmap

Exécuter `nmap -sT` sur le même périmètre et les mêmes ports, exclusivement dans
le laboratoire autorisé.

**Attendu :** les ports ouverts coïncident. Les écarts sont analysés et
documentés, pas écartés.

**Observé :** *à compléter*

### S6 — Charge et limitation de débit

Scanner le périmètre complet, mesurer la durée et vérifier que le débit observé
respecte la limite configurée.

**Observé :** *à compléter*

### S7 — Annulation et redémarrage

Lancer un scan long, l'annuler, vérifier que les résultats partiels sont
conservés. Puis relancer un scan, arrêter le serveur en cours de route, le
redémarrer.

**Attendu :** le scan interrompu passe en `failed` / `interrupted`, les actifs
découverts restent intacts.

**Observé :** *à compléter*

## Limites rencontrées

*à compléter*

## Conclusion

*à rédiger après exécution des scénarios. Ne rien écrire ici avant.*
