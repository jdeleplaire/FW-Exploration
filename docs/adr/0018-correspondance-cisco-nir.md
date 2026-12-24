# ADR-0018 — Correspondance Cisco ↔ NIR (ASA, FTD, FMC)

- **Statut :** accepté (validé le 2026-12-24)
- **Date :** 2026-12-24
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La sous-phase 5.4 ajoute Cisco : ASA 9.x (contexte unique ou multiple) et les pare-feu FTD gérés par
le FMC. Décisions toujours en vigueur : **fichier exporté** (aucune connexion à la console, C5),
**une politique par pare-feu**.

Particularités à traiter :
- la politique d'un ASA est faite d'access-lists liées à une interface, puis d'une access-list
  globale ;
- une interface sans access-list laisse passer le trafic selon son **niveau de sécurité** ;
- les règles visent l'adresse **réelle** d'un serveur publié, après traduction ; les autres
  constructeurs couverts visent l'adresse d'avant traduction ;
- côté FMC, une politique d'accès **hérite** d'une autre, et l'action par défaut peut accepter.

Le format NIR (ADR-0004) ne change pas.

## Options envisagées
1. **Interroger l'API du FMC.** Écartée : contraire à C5 et à la décision « fichier exporté ».
2. **Lire l'export `.sfo` du FMC.** Écartée : format binaire propre au FMC, non documenté.
3. **Lire le JSON de l'API REST enregistré dans un fichier** pour le FMC, et
   `show running-config` pour l'ASA et le FTD. Retenue.

## Décision

### Formats et détection
| Analyseur | Fichier | Détection |
|---|---|---|
| `cisco.asa` | texte de `show running-config` (ASA ou FTD) ; plusieurs contextes dans un même fichier admis | ligne de version, ou commandes propres à l'ASA |
| `cisco.fmc` | un JSON, ou une archive `.tar.gz` ou `.tar` de réponses de l'API REST | types propres au FMC (`AccessPolicy`, `AccessRule`, `FTDNatPolicy`…) |

La lecture d'archive bornée de l'ADR-0017 est désormais commune (`parsers/archive.py`). Les secrets
sont masqués dès la lecture de la ligne ou du JSON.

### Structure NIR produite — ASA et FTD
| Cisco | NIR |
|---|---|
| fichier | `Device`, un contexte par configuration (contexte système compris) |
| interface avec `nameif` | `Interface` et `Zone` |
| `object`, `object-group`, `name`, valeurs en clair | objets et groupes ; les valeurs en clair deviennent des objets implicites |
| access-list liée par `access-group` | `Rulebase` par interface et par sens, puis base globale |
| access-list FTD `advanced` | `Rulebase` globale ; noms des règles repris des remarques `rule-id` |
| NAT manuel, NAT d'objet, `after-auto` | trois `NatRulebase`, dans cet ordre |
| `route`, `ipv6 route` | routes statiques |
| `ssh`, `telnet`, `http`, comptes, NTP, SNMP, syslog, AAA, bannière | administration |
| access-list d'un VPN, d'une capture, de l'accès au pare-feu lui-même | conservée, non auditée |

### Structure NIR produite — FMC
- Un équipement par pare-feu à qui une politique est affectée (membres d'une paire ou d'un groupe
  compris), sinon un par politique qu'aucune autre n'hérite.
- **Politique effective** : règles obligatoires du parent puis de l'enfant, règles par défaut de
  l'enfant puis du parent. L'action par défaut héritée est celle du parent.
- Une règle « Monitor » ne décide rien : elle est conservée hors de la politique.

### Rien n'est élargi en silence
- Une entrée d'access-list non comprise reste à sa place, telle quelle, et lève un point
  **bloquant** : elle n'est jamais lue comme « any ».
- Un nom non défini devient un ensemble opaque.
- Les critères sans équivalent (SGT, catégorie d'URL, VLAN…) marquent la règle
  `cisco.approximated`, avec un point bloquant.
- Règle, politique ou page absente de l'export FMC : signalée.

### Conservation et aller-retour
- Chaque élément garde ses lignes d'origine (`cisco.source`) et une empreinte de ses faits
  (`cisco.digest`). Le renderer réécrit les lignes telles quelles tant que les faits n'ont pas
  changé, et ne régénère que ce qui a été modifié.
- Critère vérifié : `parse → render → parse` équivalent et second rendu identique, sur les trois
  configurations synthétiques et sous altérations aléatoires.
- **FTD** : le texte régénéré sert à la revue ; la politique se modifie dans le FMC.
- **FMC** : import en lecture seule, sans export natif.

### Conversion
Vers l'ASA :
- une access-list par zone source, rattachée à ses interfaces ; une interface sans règle reçoit un
  refus explicite ;
- une autorisation qui perdrait un critère (zone de destination, application, utilisateur,
  négation…) est écrite **inactive**, avec un point bloquant ; un refus reste actif, plus large,
  également signalé ;
- les profils de sécurité (IPS, antivirus…) ne sont pas écrits ; la règle reste active et la perte est
  signalée ;
- `same-security-traffic permit inter-interface` est ajouté, les niveaux de sécurité ne portant
  plus de sens.

Depuis Cisco, un point **bloquant** est levé pour : une règle visant une adresse traduite (elle
devrait viser l'adresse publique), les flux permis par niveau de sécurité, les access-lists
sortantes, les entrées non comprises et les règles approchées.

### Audit
- Le rejet final n'est jugé que sur la dernière base (l'access-list globale quand elle existe).
- NTP réglé dans le contexte système : non reproché aux autres contextes.
- Un objet cité par une commande non analysée n'est pas « inutilisé ».
- Pack `rules/cisco` 1.0.0, quatre règles, toutes `reference_a_verifier: true` : administration
  ouverte à toute adresse, trafic permis par niveau de sécurité, délai SSH supérieur à 10 minutes,
  action par défaut FMC qui accepte.

### Partage du code
Constantes et fonctions communes dans `vendors/cisco.py`. **Aucune dépendance nouvelle.**

## Conséquences
- (+) Audit de la politique effective, héritage FMC et niveaux de sécurité compris.
- (+) Une configuration ASA non modifiée est rendue ligne pour ligne, secrets exceptés.
- (−) FMC : interfaces, routes et administration des pare-feu absentes ; importer en plus le
  `show running-config` du FTD. Les deux imports ne sont pas reliés.
- (−) FMC : les objets qu'aucune règle ne cite ne sont pas repris, donc pas signalés « inutilisés ».
- (−) Conversion vers l'ASA : le trafic entre deux hôtes d'une même zone à plusieurs interfaces suit
  les règles de l'access-list ; une acceptation intrazone implicite n'est pas reproduite.
- (−) VPN, routage dynamique, inspection (`policy-map`) : conservés, non audités.
- Révision : à chaque version majeure couverte, ou si un point ci-dessous est infirmé.

### Points à vérifier — `reference_a_verifier: true`
**Validation demandée**, idéalement sur un export réel (jamais commité).
1. Texte FTD : forme des entrées `advanced`, des remarques `rule-id` et nom `CSM_FW_ACL_`. Sources :
   échanges de la communauté Cisco ; je n'ai pas trouvé de documentation officielle.
2. Ordre d'évaluation : access-list d'interface, puis globale, puis refus implicite.
3. Interface sans access-list : trafic permis vers un niveau inférieur ; effet de
   `same-security-traffic`.
4. Entrée sans mot-clé `log` : seuls les refus sont journalisés par défaut.
5. `ssh timeout` absent : 5 minutes.
6. Dates des `time-range` : lues en UTC, le fuseau de l'équipement n'étant pas appliqué.
7. FMC : noms des champs JSON d'ordre et de section des règles (`metadata.ruleIndex`,
   `metadata.section`).
8. FMC : champs d'héritage (`metadata.parentPolicy`, `AccessPolicyInheritanceSetting.basePolicy`)
   et ordre des sections héritées.
9. FMC : `PolicyAssignment`, paires et groupes d'équipements.
10. FMC : valeurs de l'action par défaut et leur sens (accepter ou refuser).
11. FMC : règles NAT, section `AFTER_AUTO`, port d'origine et port traduit.
12. FMC : objets prédéfinis (`any`, `any-ipv4`, `any-ipv6`), valeurs propres à un équipement
    (« overrides ») et pagination.
13. Les quatre références citées par le pack `rules/cisco`.
