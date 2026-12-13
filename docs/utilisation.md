# Utilisation

## Avant de commencer

ReconForge ne sonde que les périmètres actifs déclarés dans
`reconforge.toml`. Vérifier ces périmètres dans **Paramètres** avant de créer un
scan et ne viser que les réseaux pour lesquels une autorisation d'audit existe.
Si le serveur exige un jeton, cliquer sur **Jeton API** dans l'en-tête et saisir
celui défini au démarrage. L'interface l'envoie aux appels REST, à l'export CSV
et au flux d'événements. Un accès distant demande aussi un transport TLS.

## Se repérer dans l'interface

La barre latérale contient **Vue d'ensemble**, **Scans**, **Actifs**,
**Cartographie** et **Paramètres**. Le bouton **Replier** réduit la barre ; les
icônes restent accessibles avec leur titre. L'en-tête donne le fil d'Ariane et
l'état du serveur : *Vérification…*, *Connecté*, *Dégradé*, *Déconnecté* ou
*Jeton requis*. Le bouton **Jeton API** ouvre une fenêtre de saisie et permet
d'effacer le jeton conservé dans la session de l'onglet.
L'état de santé est relu périodiquement.

### Vue d'ensemble

Les cinq compteurs affichent les appareils dont le dernier bilan de scan comporte
au moins un port ouvert, les ports ouverts de ces bilans, les services réellement annoncés,
les scans terminés et les scans actifs. Le compteur **Services** ne comprend
pas les services seulement supposés d'après un numéro de port. Zéro service
identifié ne prouve donc pas qu'aucun service n'écoute.

La page montre aussi les cinq scans les plus récents et les ports ouverts les
plus fréquents, avec le nombre de machines où chaque port a été observé. Un
clic sur la cible d'un scan récent ouvre sa page de détail.

### Scans : créer et retrouver un scan

Dans **Nouveau scan**, saisir une adresse IPv4 ou IPv6, ou un bloc CIDR
canonique, puis des ports séparés par des virgules ou une plage, par exemple
`22,80,443` ou `8000-8100`. Les ports `22,80,443` sont préremplis. Un clic sur
un périmètre autorisé renseigne le champ **Cible** avec son CIDR complet ; ce
raccourci ne modifie pas la configuration du serveur.

Cliquer sur **Lancer le scan**. Le formulaire signale les erreurs de saisie
manifestes ; le serveur contrôle ensuite la validité exacte, l'appartenance
totale au périmètre et les plafonds de ressources. En cas de refus, corriger la
cible ou réduire la liste de ports selon le message affiché. Une création
réussie ouvre directement le détail du scan. Lorsque tous les créneaux de scan
sont occupés, le serveur répond immédiatement avec le code `too_many_scans`
(HTTP 429), sans créer une tâche en attente.

L'**Historique** affiche la cible, les ports demandés, l'état, la progression,
la durée et la date de création. Le champ **Filtrer…** cherche dans la cible et
la spécification de ports ; le sélecteur d'état limite la liste à *En
attente*, *En cours*, *Terminé*, *Échec* ou *Annulé*. Cliquer sur une cible
pour ouvrir le scan correspondant.

### Détail d'un scan : suivre, annuler, comparer

La page affiche la cible, l'identifiant, l'état, le nombre de sondes achevées,
les ports demandés et les horodatages. Pendant un scan actif, la progression
et les ports ouverts signalés arrivent par un flux d'événements. Le bouton
**Annuler** n'apparaît que lorsque le scan est en attente ou en cours ; les
observations déjà enregistrées sont conservées.

La liste **Ports ouverts trouvés** est une vue du flux reçu pendant que cette
page est ouverte. Après un rechargement ou un retour sur un scan terminé, elle
peut afficher **Aucun port ouvert dans ce flux**, même si le scan a trouvé des
ports ouverts. Consulter **Actifs** et la fiche de la machine pour retrouver
les observations persistées.

Dans **Comparer avec un autre scan**, choisir un scan terminé comme référence.
La comparaison distingue les nouvelles machines, celles non revues, les ports
nouvellement ouverts, les **ports qui ne sont plus ouverts** et les changements
de service observé. *Non revue* ne signifie pas *disparue* ; un port qui n'est
plus observé ouvert n'est pas nécessairement fermé : il peut être filtré ou
injoignable. La comparaison porte sur deux scans à la fois, pas sur une
tendance temporelle continue.

### Actifs : filtrer, trier et exporter

L'inventaire visible retient les machines dont **le dernier bilan de scan**
contient au moins un port ouvert. Un scan partiel sur d'autres ports peut
remplacer ce bilan, même sans réexaminer un ancien port ouvert. Une machine
qui répond seulement en ICMP ou refuse
un port TCP reste dans les observations brutes, mais n'apparaît pas dans cette
liste. La recherche porte sur l'adresse, le nom d'hôte, le système et le
périmètre. Trois en-têtes sont triables : **Adresse**, **Ports ouverts** et
**Dernière observation**. Cliquer une seconde fois inverse l'ordre. Les
adresses sont ordonnées numériquement par le serveur, IPv4 avant IPv6.

Le bouton **CSV** télécharge `reconforge-assets.csv`. L'export est calculé par
le serveur pour au plus 10 000 actifs visibles selon la règle des ports ouverts ; il
n'applique pas le filtre de texte actuellement saisi dans le navigateur. Les
observations sans port ouvert restent accessibles dans l'historique des scans
et dans l'API brute. Une URL directe vers une fiche d'actif déjà connue reste
également utilisable.

### Fiche d'actif : lire les preuves

Cliquer sur l'adresse d'un actif pour consulter son identité, son nom d'hôte,
son adresse MAC éventuelle, son système, son état ICMP, son périmètre et ses
dates d'observation. Un système affiché est nommé dans le texte d'un service
observé ; ReconForge ne réalise pas d'empreinte de pile TCP. L'absence de
MAC ou de système ne prouve pas l'absence de l'appareil.

La table **Ports observés** contient toutes les observations conservées, de la
plus récente à la plus ancienne. Elle donne l'état, le service, la latence et
la date. **Observé** signifie que le service s'est annoncé dans des données
reçues ; **supposé** signifie que son nom vient du seul numéro de port. Si
l'inspection TLS était activée et qu'un certificat a été lu, la fiche affiche
son sujet, son émetteur, sa validité et ses noms alternatifs. Le badge
*auto-signé* compare sujet et émetteur ; il ne valide pas à lui seul la chaîne
de confiance.

Les **Avis du catalogue** rapprochent une version réellement observée d'un
petit catalogue embarqué. Ils décrivent un impact possible, sans confirmer à
eux seuls qu'une machine est vulnérable. L'absence d'avis ne garantit pas
qu'un logiciel soit à jour ou exempt de vulnérabilité.

### Cartographie

La carte affiche les mêmes appareils à port ouvert que l'inventaire. Le champ
**Filtrer…** réduit les appareils et recalcule les trois compteurs de la page :
appareils visibles, périmètres et systèmes identifiés. Chaque appareil porte
directement le logo du système identifié ; une icône générique apparaît si le
système reste inconnu. Cliquer sur un appareil ouvre sa fiche.

Le carré bleu est un périmètre autorisé. Les traits pointillés indiquent
uniquement l'appartenance logique d'un appareil à ce périmètre. Ils ne
représentent aucun câble, commutateur, route ou lien physique découvert par le
scan TCP.

### Paramètres

Cette page en **lecture seule** affiche les périmètres actifs ou désactivés et
les principales limites effectivement chargées par le serveur : adresses et
sondes par scan, concurrence, délai de connexion, débit, scans simultanés et
mode d'authentification. Aucun champ de cette page ne permet de changer un
périmètre. Modifier `reconforge.toml` et redémarrer le serveur pour appliquer
un changement autorisé.

## Interroger l'API depuis PowerShell

Les exemples ci-dessous supposent que le serveur écoute sur la boucle locale
et que `127.0.0.0/8` figure parmi les périmètres actifs.

```powershell
$base = 'http://127.0.0.1:8080/api/v1'
Invoke-RestMethod "$base/health"
Invoke-RestMethod "$base/scopes"
$body = @{ target = '127.0.0.1/32'; ports = '22,80,443' } | ConvertTo-Json
$scan = Invoke-RestMethod "$base/scans" -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "$base/scans/$($scan.id)"
Invoke-RestMethod "$base/assets?page=1&per_page=50"
```

Le flux d'événements est disponible pendant l'exécution d'un scan :

```powershell
curl.exe -N "$base/scans/$($scan.id)/events"
```

Si un jeton est configuré, les appels API doivent transmettre
`Authorization: Bearer <jeton>`. Voir [Référence de l'API](api.md) pour les
routes, les paramètres, la pagination et les codes d'erreur.

## Interpréter les états

| Affichage | Observation | Interprétation |
|---|---|---|
| **Ouvert** | Connexion TCP aboutie | Un service accepte la connexion sur ce port |
| **Fermé** | Refus explicite de connexion | La machine a répondu, sans service accepté sur ce port |
| **Filtré** | Aucune réponse avant le délai | Résultat indéterminé, ni ouvert ni fermé |
| **Injoignable** | Erreur de réseau | La cible n'a pas été atteinte |
| **Répond** | Réponse de la machine à une sonde | La machine a répondu au contrôle concerné |
| **Sans réponse** | Aucune preuve de réponse collectée | Ne signifie pas que la machine est éteinte |
| **Indisponible** pour ICMP | La sonde n'a pas pu être émise | Aucune conclusion sur la machine |

La distinction entre **Fermé** et **Filtré** est essentielle : le premier
état est une réponse, le second une absence de réponse.

## Après un redémarrage

Les scans restés en cours sont clôturés en **Échec**, avec la cause
`interrupted`. Les actifs, observations de ports et historiques déjà écrits
restent dans SQLite. Le champ de ports ouverts **en direct** d'un ancien scan
n'est pas reconstruit après rechargement ; utiliser l'inventaire et les fiches
d'actifs pour relire les données conservées.
