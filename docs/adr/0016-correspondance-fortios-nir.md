# ADR-0016 — Correspondance FortiOS ↔ NIR et import FortiManager

- **Statut :** proposé (à valider par le responsable du projet)
- **Date :** 2026-12-20
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La sous-phase 5.2 ajoute Fortinet : FortiOS (FortiGate) 7.2, 7.4 et 7.6, avec ou sans VDOM, et la
console FortiManager. Décisions du 2026-12-20 toujours en vigueur : **fichier exporté** (aucune
connexion à la console, C5), **une politique par pare-feu**. La définition de « terminé » de la
phase 5 impose : détection, parseur, normaliseur, renderer, import UI/API et aller-retour
équivalent sur fixtures.

Contraintes concernées : C5 (hors ligne), C9 (conversion par le NIR), C10 (jeux synthétiques),
§6 (fichiers hostiles), §12 (ne jamais inventer une référence constructeur). Le format NIR (ADR-0004)
ne change pas.

## Options envisagées
1. **Lire l'export JSON ou l'API de FortiManager** (ADOM, paquets de politique). Écartée : connexion
   à la console exclue, format JSON propre à chaque version, et la politique d'un ADOM n'est pas
   celle d'un équipement (paquets installés, métadonnées par équipement).
2. **Lire la sauvegarde CLI de FortiOS**, que l'opérateur obtient du FortiGate ou de FortiManager
   (révision de configuration de l'équipement géré, même format). Retenue : un seul parseur, la
   politique réellement installée sur chaque pare-feu.

## Décision

### Format et détection
Sauvegarde complète texte, **non chiffrée** : blocs `config … end`, entrées `edit … next`,
réglages `set` / `unset`. Détection par le contenu : l'en-tête `#config-version=` ou, après au
plus quelques lignes de commentaire, un premier bloc `config system global`, `config vdom` ou
`config global`. Une sauvegarde chiffrée n'est pas reconnue (aucun parseur ne l'accepte).
Le lecteur CLI (`vendors/fortinet_cli.py`, partagé par le parseur et le renderer) borne
l'imbrication à 32 niveaux et signale toute structure incohérente (bloc non fermé, `next` ou `end`
orphelin, guillemet non fermé) par une erreur d'analyse.

### Structure NIR produite
| FortiOS | NIR |
|---|---|
| sauvegarde | `Device` (nom = `hostname`, modèle et version tirés de l'en-tête) |
| VDOM (`config vdom` / `edit <nom>`) | `Context` (`vdom`) ; sans VDOM : un seul contexte `root` |
| `system zone` | `Zone` ; une interface hors zone reçoit une zone implicite de même nom (`fortinet.interface_zone`) |
| `system interface` (dans `config global`) | `Interface`, rattachée au contexte de son `vdom` |
| `firewall address` / `address6` | `Address`, tables v4 et v6 séparées (identifiants v6 de portée `ctx/ipv6`) |
| `firewall addrgrp` / `addrgrp6` | `AddressGroup` ; `exclude` conservé dans les réglages (il inverse le sens du groupe) |
| `firewall service custom` | `Service` ; s'il couvre plusieurs protocoles : `ServiceGroup` marqué `fortinet.composite`, parties implicites `fortinet.part` |
| service de protocole IP (`ALL`) | pas d'objet : extension de contexte `fortinet.any_services` ; une règle qui le cite reçoit « any » |
| `firewall service group` | `ServiceGroup` ; un membre « any » est conservé dans `fortinet.any_members` |
| `firewall schedule onetime` / `recurring` / `group` | `Schedule` (horaire ponctuel lu en UTC) |
| `firewall policy` | `SecurityRule` dans la base `security`, refus implicite final |
| `firewall vip` de type `static-nat` | `NatRule` destination dans la base `vip` (avant politique) |
| `set nat enable` d'une règle | `NatRule` source dérivée dans la base `policy-nat` (après politique) ; `ippool` en adresses traduites |
| `router static` / `static6` | `Route` |
| `system admin`, `global`, `ntp`, `snmp`, `log syslogd*`, `replacemsg admin` | `Administration` |

Objets prédéfinis lus comme « any » : l'adresse `all` (indéfinie, `0.0.0.0/0` ou `::/0`) pour sa
famille, l'horaire `always` (indéfini, ou tous les jours de 00:00 à 00:00), le service `ALL`
indéfini.

Règles :
- les profils de sécurité ne comptent que si `utm-status enable` ; `ssl-ssh-profile` n'est pas un
  profil de filtrage et reste dans les réglages conservés ;
- action inconnue lue comme refus, valeur brute conservée (`fortinet.action`) ; `ipsec` = autoriser ;
- un VIP d'un autre type (`load-balance`, `server-load-balance`, `fqdn`…) ou de protocole de
  redirection inconnu n'est pas modélisé : bloc non analysé.

### Conservation et aller-retour
- Réglages non modélisés d'un élément lu : extension `fortinet.settings` (texte brut par clé).
- Entrées et sections non lues : `UnparsedBlock` avec `fortinet.path`, rang de l'entrée
  (`fortinet.position`), rang d'une section répétée (`fortinet.repeat`) et, pour une section entière,
  `fortinet.after_policy`. Le renderer les réinsère dans l'ordre du document ; les blocs d'un autre
  constructeur sont signalés en perte.
- Le renderer écrit toujours une section `firewall policy`, même vide, qui sert d'ancre d'ordre.
- Sections d'administration conservées telles quelles avec une empreinte (`fortinet.digest`) :
  réécrites à l'identique si le NIR n'a pas changé, sinon synthétisées.
- Secrets (mots de passe, `ENC …`, clés privées, communautés SNMP) remplacés par une empreinte non
  réversible avant tout stockage ; le renderer écrit des marqueurs et lève un avertissement.

Critère d'aller-retour : `parse → render → parse` donne un NIR équivalent (`nir_equivalent`) et un
second rendu identique au premier, sur les trois fixtures synthétiques et sous mutations aléatoires
(Hypothesis, suppression et duplication de chaque nœud et de chaque réglage).

### FortiManager
L'opérateur télécharge depuis FortiManager la **révision de configuration** de chaque équipement
géré (historique des révisions), au format de sauvegarde FortiOS, et l'importe comme un FortiGate.
`config system central-management` / `set type fortimanager` est relevé en extension d'équipement
(`fortinet.central_management`) et signalé (information) : les corrections devront passer par la
console. Aucune lecture d'ADOM ni de paquet de politique non installé.

### Audit
- Indices d'origine pour le moteur : objets prédéfinis, implicites et non résolus exclus des
  constats « objet inutilisé ».
- Pack `rules/fortinet` 1.0.0 : profils de sécurité absents sur une règle d'autorisation,
  compte `admin` par défaut présent, journalisation du trafic absente. Les trois règles portent
  `reference_a_verifier: true`.

### Partage du code
Constantes, lecteur et écrivain CLI et faits d'administration vivent dans `fwaudit/vendors/`
(`fortinet.py`, `fortinet_cli.py`, `fortinet_admin.py`) : le parseur et le renderer ne s'importent
pas l'un l'autre (test d'architecture), et aucune traduction directe entre constructeurs n'existe.

## Conséquences
- (+) Les packs ANSSI et Fortinet s'appliquent à chaque VDOM ; l'administration globale n'est
  auditée que sur le premier contexte.
- (+) Conversion Palo Alto ↔ Fortinet par le NIR, pertes signalées au rapport de conversion.
- (+) Aucune connexion à FortiManager : rien ne change pour C5 ni pour le modèle de menaces.
- (−) Les VIP autres que `static-nat`, le VPN, le routage dynamique, la haute disponibilité et la
  journalisation du refus implicite ne sont pas modélisés (conservés tels quels).
- (−) Un FortiManager gérant de nombreux équipements impose un import par révision.
- Révision : à chaque version majeure de FortiOS couverte, ou si un point ci-dessous est infirmé.

### Points à vérifier — `reference_a_verifier: true`
Ces éléments viennent de la documentation publique de FortiOS telle que je la connais ; je ne peux
pas en garantir l'exactitude pour chaque version : **validation demandée**, idéalement sur une
sauvegarde réelle (jamais commitée).
1. Listes d'objets prédéfinis (adresses, services, horaires, profils) selon la version.
2. Valeurs par défaut supposées quand un réglage est absent : `admintimeout` 5 minutes,
   `logtraffic utm`, serveur NTP FortiGuard, SNMP `query-v1` et `query-v2c` activés, versions SNMP
   lues seulement si `sysinfo` est activé.
3. Masque générique (`wildcard`) : inversion du masque supposée.
4. Fuseau des horaires ponctuels : lus en UTC faute d'information de fuseau exploitable.
5. Chemin de téléchargement d'une révision dans FortiManager (intitulés variables selon la version).
6. Sémantique des VIP : seul `static-nat` est traduit ; `portforward` avec protocoles TCP, UDP et
   SCTP.
7. Effet de `logtraffic utm` (journalisation des seules sessions avec événement de sécurité) lu
   comme « pas de journalisation complète ».
8. Exclusion de `ssl-ssh-profile` des profils de sécurité.
9. Journalisation du refus implicite (`fwpolicy-implicit-log`) : non modélisée.
