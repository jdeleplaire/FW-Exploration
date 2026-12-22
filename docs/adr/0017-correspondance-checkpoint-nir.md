# ADR-0017 — Correspondance Check Point ↔ NIR (management, multi-domaine, Gaia)

- **Statut :** proposé (à valider en fin de sous-phase 5.3)
- **Date :** 2026-12-22
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La sous-phase 5.3 ajoute Check Point : serveur de management R81.20 et R82, serveur multi-domaine, et
système Gaia. Décisions toujours en vigueur : **fichier exporté** (aucune connexion à la console,
C5), **une politique par pare-feu**.

Particularités à traiter :
- la politique vit sur le serveur de management, pas dans la configuration de la passerelle ;
- un paquet enchaîne des **couches ordonnées** : un trafic doit être accepté par chacune ;
- une règle peut renvoyer à une **couche en ligne** (« Apply Layer ») ;
- une couche globale réserve un emplacement aux règles du domaine (« place-holder ») ;
- chaque règle vise des passerelles (« Install On ») ;
- l'administration du système (comptes, NTP, SNMP…) est dans Gaia, hors de la politique.

Le format NIR (ADR-0004) ne change pas.

## Options envisagées
1. **Se connecter à la Management API.** Écartée : contraire à C5 et à la décision « fichier
   exporté ».
2. **Lire les anciens fichiers `objects_5_0.C` et `rulebases_5_0.fws`.** Écartée : format interne,
   non documenté, abandonné par les versions couvertes.
3. **Lire le JSON de la Management API enregistré dans un fichier** (archive de l'outil d'export de
   paquet de politique, ou réponses de `mgmt_cli … --format json`), et `show configuration` pour
   Gaia. Retenue.

## Décision

### Formats et détection
| Analyseur | Fichier | Détection |
|---|---|---|
| `checkpoint.management` | archive `.tar.gz` ou `.tar`, ou un seul document JSON | signature gzip ou tar ; JSON contenant un type propre à la Management API |
| `checkpoint.gaia` | texte de `show configuration` (clish) | commandes propres à Gaia |

Les documents d'une archive sont **classés par leur contenu** (paquet, couche, base NAT, objet), non
par leur nom : le format exact de l'index de l'outil d'export n'a pas pu être vérifié. Le nom de
fichier ne sert qu'à rattacher une couche ou une base NAT livrée sans en-tête.

Archive hostile par hypothèse (ADR-0008) : lue en mémoire, rien n'est écrit sur disque ; au plus
5000 entrées, 256 Mio décompressés, taux de compression 200 (libre jusqu'à 16 Mio) ; liens,
fichiers spéciaux, chemins absolus ou sortants refusés. Les secrets sont masqués dès la lecture du
JSON ou de la commande.

### Structure NIR produite
| Check Point | NIR |
|---|---|
| passerelle, cluster, système virtuel | `Device` (rôle `gateway`), un contexte : la politique installée |
| paquet sans passerelle cible dans l'export | `Device` (rôle `policy-package`) |
| serveur de management | `Device` (rôle `management`), un contexte par **domaine** : objets, règles et couches qu'aucune politique n'utilise |
| couche ordonnée | `Rulebase` (ordre 0, 1…) ; à partir de la deuxième : `checkpoint.complementary_layer` |
| couche en ligne | règles mises à plat à la place de la règle parente, critères **restreints par intersection exacte** ; action implicite de la couche ajoutée en fin |
| emplacement de domaine | règles de la couche suivante insérées à cet endroit |
| `host`, `network`, `address-range`, `wildcard`, `dns-domain` | `AddressObject` ; double pile : groupe de valeurs implicites |
| `group`, `group-with-exclusion` | `AddressGroup` ; exclusion calculée exactement, opaque si c'est impossible |
| `dynamic-object`, `updatable-object`, objet inconnu ou illisible | `AddressGroup` dynamique (opaque) |
| `security-zone`, `access-role` | `Zone`, `UserGroup` |
| `service-tcp`, `-udp`, `-sctp`, `-icmp`, `-icmp6`, `-other`, `service-group` | `ServiceObject`, `ServiceGroup` ; opaque si le service ne se réduit pas à des ports |
| `application-site*` | `Application` |
| base NAT | `NatRulebase` évaluée après la politique ; règles de sécurité écrites avant traduction |
| Gaia | `Device` (`checkpoint.system` = `gaia`) : interfaces, routes statiques, administration |

**Politique d'une passerelle** : le paquet installé (`policy.access-policy-name`), sinon ceux qui la
ciblent. Si plusieurs conviennent, chacun est analysé et le rapport le signale.

**Rien n'est élargi en silence.** Un critère que le NIR ne peut pas représenter (service nié, zone
mêlée à des adresses, protocole inspecté, intersection sur un domaine…) est marqué
`checkpoint.approximated` et signalé **bloquant**. Une couche en ligne absente de l'export est lue
comme un refus, également bloquante. Une règle sans trafic commun avec sa règle parente figure comme
désactivée.

### Conservation et aller-retour
- Le renderer produit **un document JSON** aux formes de la Management API : paquets, couches avec
  sections, bases NAT, objets, documents non interprétés. L'application le relit.
- Les couches et objets communs à plusieurs passerelles sont réunis par identifiant. Si une règle
  ou un objet n'a été modifié que pour une passerelle, l'export ne peut pas porter les deux
  versions : point bloquant, la première est gardée.
- Une règle mise à plat garde ses colonnes propres (`checkpoint.own`) et une empreinte
  (`checkpoint.digest`) ; si ses critères ont été modifiés, les nouveaux sont écrits.
- Gaia : lignes réécrites à l'identique si rien n'a changé, sinon régénérées depuis le NIR.
- Critère vérifié : `parse → render → parse` équivalent et second rendu identique, sur les trois
  fixtures et sous altérations aléatoires des attributs.

**Limite importante : ce JSON n'est pas chargeable tel quel dans un serveur de management.** Il sert
à la revue et au diff. La production de commandes `mgmt_cli` relève de la phase 8 (export durci).

### Conversion vers un autre constructeur
Mettre bout à bout des couches ordonnées changerait le sens de la politique. Les renderers PAN-OS et
FortiOS lèvent donc un point **bloquant** pour chaque couche complémentaire et chaque règle
approchée (`layered_policy_issues`). Dans l'autre sens, une politique PAN-OS ou FortiOS devient un
paquet à couche unique, avec une passerelle par contexte ; zones et adresses dans une même colonne,
profils et applications combinées à des services sont signalés.

### Audit
- Couche complémentaire : les contrôles « source, destination, service quelconques » et « rejet
  final » n'y sont pas évalués, puisque « tout accepter » y est l'usage normal.
- Objet « inutilisé » : seulement s'il n'est cité nulle part dans l'export (règle, « Install On »,
  passerelle, couche ou base non analysée).
- Pack `rules/checkpoint` 1.0.0, trois règles, toutes `reference_a_verifier: true` : compte `admin`
  par défaut (Gaia), action implicite « Accept » de la première couche, délai d'inactivité supérieur
  à 10 minutes.

### Partage du code
Constantes et fonctions communes dans `vendors/checkpoint.py` et `vendors/checkpoint_gaia.py`.
Aucune dépendance nouvelle : `tarfile`, `zlib` et `json` de la bibliothèque standard.

## Conséquences
- (+) Audit de la politique réellement appliquée à chaque passerelle, multi-domaine compris.
- (+) Correction de l'équivalence NIR : le tri des listes ne dépend plus de l'ordre des clés.
- (−) Deux imports pour une vue complète : politique et Gaia, non reliés entre eux.
- (−) VPN, Threat Prevention, HTTPS Inspection, QoS : conservés, non audités.
- (−) Les **règles implicites des propriétés globales** ne figurent pas dans l'export : non
  auditées, le rapport le rappelle.
- Révision : à chaque version majeure couverte, ou si un point ci-dessous est infirmé.

### Points à vérifier — `reference_a_verifier: true`
Ces éléments viennent de la documentation publique telle que je la connais. **Validation demandée**,
idéalement sur un export réel (jamais commité).
1. Contenu exact de l'archive de l'outil d'export : noms de fichiers, index, présence des
   passerelles, des couches en ligne et de la base NAT.
2. Emplacement de domaine (`place-holder`) : les règles du domaine viennent de la couche qui suit la
   couche globale dans `access-layers`.
3. `policy.access-policy-name` donne bien le paquet installé ; `installation-targets` vaut « all »
   quand toutes les passerelles sont visées.
4. Masque générique : sens de `ipv4-mask-wildcard` repris tel quel.
5. Action implicite absente de l'export : lue « Drop ».
6. « Track » différent de « None » lu comme une journalisation en fin de session.
7. Actions « Ask », « Inform » et authentification : lues comme des autorisations.
8. NAT : règles de sécurité écrites avec les adresses avant traduction.
9. Dates des objets « time » : fuseau lu dans la valeur fournie, UTC à défaut.
10. Syntaxe Gaia : `net-access telnet`, `message banner`, `aaa`, `snmp agent-version`, options des
    routes statiques selon la version.
11. Règles implicites : absentes de l'export.
