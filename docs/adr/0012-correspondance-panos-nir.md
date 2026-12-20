# ADR-0012 — Correspondance PAN-OS ↔ NIR (parseur et renderer 1.0.0)

- **Statut :** proposé (phase 3, en attente de validation)
- **Date :** 2026-12-19
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La phase 3 livre le premier constructeur : PAN-OS (XML `running-config`, pare-feu autonome,
multi-vsys). La règle 5 de `CLAUDE.md` impose une conversion via le NIR seulement
(`parsers/paloalto` → `model/` → `renderers/paloalto`). Critère de sortie : un aller-retour
natif → NIR → natif → NIR **équivalent** (`nir_equivalent`) sur les jeux synthétiques.

Contraintes concernées :
- C5 : aucun appel réseau ;
- C10 : jeux synthétiques uniquement ;
- §6 : les fichiers importés sont hostiles ;
- §12 : ne jamais inventer une référence constructeur.

## Options envisagées
1. **Correspondance « sémantique d'abord »** : ce qui est compris passe dans les champs NIR. Le
   reste est conservé tel quel (bloc non analysé, extension `paloalto.*`). Une sémantique incertaine
   est signalée dans le rapport. Avantages : sans perte, honnête, testable par aller-retour.
   Inconvénient : rapports plus longs.
2. **Correspondance « au mieux »**, qui interprète les cas ambigus : risque d'élargir silencieusement
   une règle. Écartée.

## Décision
Option 1. Règles de correspondance :

### Structure
| PAN-OS | NIR |
|---|---|
| `devices/entry` | `Device` (vendor `paloalto`) ; nom d'entrée dans `paloalto.device_entry` |
| `vsys/entry` | `Context` (un par vsys, identifiants préfixés par le vsys) |
| `<shared>` (objets) | copiés dans chaque contexte, portée `ctx/shared`, extension `paloalto.scope=shared` ; un objet local masque l'objet partagé de même nom |
| interfaces `ethernet`, `aggregate-ethernet`, unités `loopback`/`tunnel`/`vlan` | `Interface` (identifiant propre au contexte), affectation par zone, puis `<import>`, puis premier vsys |
| zones | `Zone` (type dans `paloalto.zone_type`) |
| routes statiques (virtual-router) | `Route` (+ `paloalto.virtual_router`, `paloalto.family`) |
| comptes, NTP, SNMP, profils de gestion | `AdminAccess` du premier contexte ; services d'administration déduits des `interface-management-profile` (lecture seule) |
| tout élément non compris | `UnparsedBlock` (XML, secrets masqués) avec `paloalto.path` et `paloalto.position` |

### Règles et objets
- Une règle de sécurité exige `from`, `to`, `source`, `destination`, `application` et `service`
  lisibles. Une liste absente, vide ou ambiguë n'est **jamais** lue comme « any ». Sinon la règle
  reste non analysée et un point BLOQUANT `rule.incomplete` est émis.
- Actions : `allow` donne ALLOW et `deny` donne DENY. `drop` donne DENY avec l'action d'origine en
  extension. `reset-*` donne REJECT ; le rendu canonique de REJECT est `reset-both`. Une action
  inconnue donne un point BLOQUANT.
- Adresses littérales dans une règle → `AddressObject` + `paloalto.literal`.
- Nom inconnu (EDL, région) → groupe dynamique opaque `unresolved:<nom>` + avertissement.
  Service inconnu → groupe vide + BLOQUANT.
- Masque générique (`a.b.c.d/m.m.m.m`) → objet opaque conservé.
- Base de règles : portée globale. L'action implicite est DENY, et
  `paloalto.intrazone_default=allow` est porté en information.
- NAT : stade avant politique, adresses avant traduction. Les formes de traduction non modélisées
  sont conservées en extension.
- Secrets : tout le document est masqué **avant** analyse. Chaque valeur est remplacée par
  `FWAUDIT-SECRET-REF:<empreinte>`, une empreinte HMAC-SHA256 tronquée calculée avec une clé dérivée
  (HKDF) de la clé maîtresse. Le marqueur est relu à la réimportation, et le rendu le signale en
  avertissement.

### Robustesse (constats des tests par propriétés)
Entrées refusées, avec un avertissement `entry.rejected` :
- entrées sans nom ;
- noms en double ;
- attributs inattendus.

Éléments laissés non analysés :
- éléments singuliers répétés ;
- conteneurs portant des attributs ;
- services sans port lisible ;
- planifications inconnues.

Toute incohérence restante lève une erreur explicite (`configuration PAN-OS incohérente`), jamais
un NIR faux.

### Points à vérifier — `reference_a_verifier: true`
Ces valeurs viennent de la documentation publique PAN-OS telle que je la connais. Je ne peux pas
en garantir la référence exacte pour chaque version : **validation demandée**.
1. **`log-end` absent vaut `yes`** (journalisation en fin de session par défaut). Le parseur pose
   alors `log_end=True` et `paloalto.log_end_default`.
2. **Services prédéfinis** : `service-http` = TCP 80 et 8080, `service-https` = TCP 443. Les
   valeurs peuvent varier selon la version.
3. **Règles par défaut** : `intrazone-default` autorise et `interzone-default` refuse, quand
   aucune surcharge n'est présente. Une section `default-security-rules` reste pour l'instant un
   bloc non analysé.
4. **`application-default`** : approché par « services any » avec un avertissement. La sémantique
   exacte (ports standard de chaque application) dépend de la base App-ID, absente hors ligne.

## Conséquences
- (+) Aller-retour équivalent démontré sur les trois jeux synthétiques. Le rendu est stable, et un
  test par mutation (suppression, duplication, texte) vérifie qu'aucune entrée ne fait planter le
  parseur ni n'élargit une règle.
- (+) Les blocs non analysés sont réinsérés à leur position : l'export régénéré reste fidèle.
- (−) Panorama (device-group, template) n'est pas couvert par ce parseur : depuis la phase 5.1,
  un export Panorama est détecté et confié au parseur Panorama (ADR-0015).
- (−) Le cas résiduel connu, `<network>` dupliqué contenant `<ethernet>`, ne vaut que pour une
  entrée doublement pathologique : il est accepté et documenté par les tests.
- Révision : à chaque nouvelle version majeure de PAN-OS couverte, ou si l'un des points à vérifier
  est infirmé.
