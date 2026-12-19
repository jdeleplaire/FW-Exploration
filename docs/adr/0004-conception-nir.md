# ADR-0004 — Conception détaillée du modèle neutre (NIR)

- **Statut :** accepté (validé le 2026-12-19) (complète l'ADR-0001, accepté sur le principe)
- **Date :** 2026-12-19

## Contexte
Le NIR est le cœur du projet (§5 du prompt maître). Il doit permettre l'audit générique, la conversion
sans perte silencieuse, la corrélation avec les logs et le durcissement. Ses évolutions coûtent cher
(migrations), d'où cette conception avant la phase 2.

Difficultés principales :
- **sémantiques d'évaluation différentes** : ACL par interface (ASA) contre politique par paires de
  zones (SRX, FortiOS) ou politique globale (PAN-OS, Check Point) ; ordre premier-correspondant ;
  règles implicites ; pré- et post-règles (Panorama) ; couches ordonnées et en ligne (Check Point) ;
- **NAT** évalué avant ou après la politique de sécurité, sur adresses pré- ou post-NAT selon le
  constructeur ;
- **objets non traduisibles** : applications, profils de sécurité, identités.

## Décision

### 1. Structure générale
```
NirDocument
├── nir_version: "MAJEUR.MINEUR.CORRECTIF"
├── meta: import (empreinte du fichier, date, parseur et version, constructeur détecté)
└── devices: list[Device]
    └── Device (constructeur, modèle, version d'OS, nom logique)
        └── contexts: list[Context]   # VDOM, vsys, contexte ASA, instance logique SRX, domaine CP
            ├── interfaces, zones, routes
            ├── objects: addresses, address_groups, services, service_groups,
            │            applications, schedules, user_groups, security_profiles
            ├── rulebases: list[Rulebase]  # ordonnées, avec sémantique explicite
            ├── nat_rulebases: list[NatRulebase]
            └── admin_access: AdminAccess
```
Le NIR est **à plat et référencé par identifiant** : un groupe référence les identifiants de ses
membres, une règle référence des objets. Un index résout les références et détecte les références
pendantes et les cycles (erreur d'import explicite).

### 2. Identité et traçabilité (sans perte)
Tout élément hérite de `NirElement` :
- `id` : identifiant stable, déterministe (hash du type, du contexte et du nom d'origine) pour que deux
  imports successifs d'une même configuration produisent les mêmes identifiants (diff de versions,
  rattachement des logs) ;
- `name` : nom d'origine, conservé à l'identique ;
- `source_ref` : fichier, ligne de début et de fin **ou** XPath, empreinte du fragment d'origine ;
- `vendor_extensions` : dictionnaire typé `{clé: JsonValue}` pour tout attribut non modélisé, avec
  espace de noms par constructeur (`paloalto.*`, `fortinet.*`…) ;
- `comment`, `tags`.

Tout bloc de configuration **non reconnu** par le parseur est conservé comme `UnparsedBlock` (texte
brut et `source_ref`) dans le contexte : il apparaît dans le rapport d'import et n'est jamais ignoré
silencieusement.

### 3. Sémantique d'évaluation explicite
- `Rulebase.match_scope` : `global`, `zone_pair`, `interface_in`, `interface_out`.
- `Rulebase.order` et `Rulebase.stage` : position dans la chaîne d'évaluation (`pre`, `main`, `post`,
  `default`), pour représenter Panorama, les couches Check Point et les règles par défaut.
- `Rulebase.implicit_action` : action implicite en fin de base (`deny` le plus souvent), avec
  journalisation implicite ou non. Les règles implicites ne sont **jamais** matérialisées comme des
  règles ordinaires ; elles sont modélisées à part pour que l'audit « absence de règle de rejet
  finale explicite » reste possible.
- `NatRulebase.evaluation` : `before_policy` ou `after_policy` ; `SecurityRule.address_space` :
  `pre_nat` ou `post_nat`. La conversion entre constructeurs aux sémantiques différentes recalcule
  les adresses et signale toute ambiguïté dans le rapport de conversion.

### 4. Valeurs et opérations ensemblistes
- Adresses : `ipaddress` de la bibliothèque standard ; types `host`, `network`, `range`, `fqdn`,
  `wildcard` (masque non contigu, Cisco), `any`. Normalisation en **ensembles d'intervalles**
  d'entiers (IPv4 et IPv6 séparés) ; les FQDN et wildcards non contigus sont traités à part (le FQDN
  n'est pas résolu : aucun appel réseau, C5).
- Services : protocole (numéro IANA), intervalles de ports source et destination, type et code ICMP.
- Opérations sur ensembles d'intervalles triés et fusionnés : union, intersection, différence,
  inclusion, recouvrement, cardinalité. Complexité O(n log n). Utilisées pour : règles masquées,
  redondantes, trop larges, comparaison avant/après durcissement.
- **Tests par propriétés** (hypothesis) : lois d'algèbre d'ensembles (associativité, commutativité,
  absorption, De Morgan relativement à l'univers), cohérence avec une implémentation de référence
  naïve sur de petits univers.

### 5. Entités
`Interface`, `Zone`, `AddressObject`, `AddressGroup` (statique ou dynamique : la définition d'un
groupe dynamique est conservée, non résolue), `ServiceObject`, `ServiceGroup`, `Application`
(identifiant constructeur et éventuelle correspondance vers des services, **jamais inventée**),
`Schedule`, `UserGroup`/`IdentitySource`, `SecurityProfileRef` (référence opaque et nom),
`SecurityRule`, `NatRule` (statique, dynamique, source, destination, bidirectionnelle), `Route`
(statique uniquement en v1), `AdminAccess` (services d'administration par interface, protocoles
autorisés, bannière, AAA, NTP, syslog, SNMP, comptes locaux **sans secret**, délai de session).

### 6. Secrets
Les valeurs secrètes (PSK, hash, communautés SNMP) sont remplacées à l'import par un
`SecretRef` (type, empreinte tronquée non réversible, emplacement). La valeur n'est conservée,
chiffrée, que si l'option est activée (ADR-0008). Un renderer qui rencontre un `SecretRef` sans valeur
émet un marqueur explicite et une entrée du rapport.

### 7. Équivalence sémantique (tests aller-retour)
`natif → NIR → natif → NIR` doit donner deux NIR **équivalents**. L'équivalence est une fonction du
projet, `nir_equivalent(a, b)`, qui compare après normalisation : ordre des membres de groupes,
casse non significative, représentation canonique des adresses et des ports, et ignore `source_ref`.
La comparaison porte sur le NIR et non sur le texte, car un renderer peut légitimement réordonner ou
reformater.

### 8. Rapport de conversion
`ConversionReport` : liste de `ConversionIssue` (élément source, fonctionnalité, criticité
`info`/`warning`/`loss`/`blocking`, explication, action proposée). Une conversion contenant un
élément `blocking` produit une sortie marquée **incomplète** et non exportable sans acquittement
explicite par l'utilisateur (tracé dans le journal d'audit).

### 9. Versionnement et migrations
- `nir_version` sémantique : MAJEUR pour une rupture de schéma, MINEUR pour un ajout rétrocompatible.
- Chaque NIR persisté porte sa version ; des fonctions de migration pures `migrate_x_to_y` sont
  testées. Le JSON Schema de chaque version est exporté dans `docs/nir/schema-<version>.json`.

### 10. Hors périmètre v1
VPN (IPsec, SSL), routage dynamique, QoS, haute disponibilité (conservés en `vendor_extensions`
ou `UnparsedBlock`).

## Conséquences
- (+) Les audits génériques ne dépendent d'aucune syntaxe constructeur.
- (+) Le rapport d'import rend visibles les éléments non compris, ce qui compense en partie
  l'absence de configurations réelles pour les tests (C10).
- (−) La représentation explicite de la sémantique alourdit le modèle et les renderers.
- (−) L'identifiant déterministe impose des règles de nommage stables par constructeur (documentées
  dans le guide « ajouter un constructeur »).
