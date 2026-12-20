# Écrire une règle d'audit

Ce guide explique comment ajouter ou modifier une règle dans un pack (`rules/<pack>/`). Le format et
ses choix sont décrits dans l'[ADR-0013](../adr/0013-moteur-audit-declaratif.md).

## 1. Principes

- **Une règle porte sur le NIR, jamais sur la syntaxe native.** Elle compare des *faits* calculés
  pour un *sujet* : une règle de sécurité, une base de règles, un accès d'administration…
- **Ne jamais inventer une référence.** Si le document ou la section exacts ne sont pas certains,
  mettez `reference_a_verifier: true`. Les rapports l'affichent alors, et la règle doit être
  signalée à la validation de la PR (§12 du prompt maître).
- **Ne pas recopier un référentiel sous licence** (CIS Benchmarks, par exemple) : citez son
  identifiant seulement.
- **Ne jamais utiliser de données réelles**, ni dans les exemples ni dans les tests (C10).

## 2. Anatomie d'un fichier

Un fichier par règle, nommé d'après l'identifiant en minuscules
(`flt-010-services-sensibles.yaml`). Exemple commenté :

```yaml
id: ANSSI-FLT-010              # unique, stable : PREFIXE-FAMILLE-NNN
title: Services sensibles autorisés depuis toute source
description: >-                # le risque, en une ou deux phrases
  Une règle active autorise depuis n'importe quelle source des services sensibles.
referential: anssi             # égal au référentiel du pack (pack.yaml)
reference:
  document: "Titre exact du document"
  section: "Section ou identifiant de recommandation"
  version: "Éditeur, version ou date"
reference_a_verifier: true     # obligatoire en cas de doute
severity: high                 # info | low | medium | high | critical
vendors: [any]                 # ou [paloalto], [fortinet, cisco]…
condition:
  subject: security_rule       # nature des éléments examinés : un constat par élément retenu
  match:
    all:
      - {fact: enabled, is: true}
      - {fact: action, eq: allow}
      - {fact: source_is_any, is: true}
      - fact: services
        overlaps:
          - {protocol: tcp, ports: "445"}
          - {protocol: udp, ports: "137-138"}
message: "La règle « {name} » expose des services sensibles à toute source."
remediation:
  generic: "Limiter ces services à des sources maîtrisées."
  paloalto: "Texte propre à PAN-OS (facultatif)."
false_positives:
  - "Cas connus où la règle se déclenche à tort, ou ne peut pas conclure."
```

Champs facultatifs :

| Champ | Rôle | Valeur par défaut |
|---|---|---|
| `versions` | versions d'OS concernées (information) | toutes |
| `vendor_specific` | autorise le fait `extensions` (lecture d'une extension constructeur) | `false` |
| `message` | texte du constat | `{name}` |

Dans `message` :
- `{name}`, `{context}` et `{device}` sont toujours remplacés ;
- `{<fait>}` l'est pour un fait texte ou entier, par exemple `{shadowed_by}` ou `{position}` ;
- un nom inconnu reste tel quel.

## 3. Conditions

Une condition est un arbre :

- `all: [...]` : toutes vraies ;
- `any: [...]` : au moins une vraie ;
- `not: {...}` : négation ;
- une comparaison `{fact: <fait>, <opérateur>: <valeur>}`, avec **un seul** opérateur.

La profondeur est limitée à 8.

| Type de fait | Opérateurs |
|---|---|
| booléen | `is`, `empty` |
| entier | `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `empty` |
| texte | `eq`, `ne`, `in`, `not_in`, `empty` |
| liste de textes | `contains`, `not_contains`, `contains_any`, `empty` |
| services | `overlaps` (liste de `{protocol, ports}`), `empty` |
| extensions | `has_key` (règles `vendor_specific` seulement) |

**Fait inconnu.** Un fait vaut `None` quand l'outil ne peut pas conclure (services approchés,
donnée non modélisée par le parseur…). Toute comparaison est alors fausse, sauf `empty`.
Conséquence : écrivez `{fact: logged, is: false}` plutôt que `not: {fact: logged, is: true}`.
La négation d'un fait inconnu est vraie et produirait un faux constat.

## 4. Catalogue des faits

La référence est `CATALOG` dans `src/fwaudit/audit/facts.py`. Tous les sujets ont `name`, et la
plupart ont aussi `tags` et `extensions`.

| Sujet | Faits principaux |
|---|---|
| `security_rule` | `enabled`, `action` (`allow`, `deny`, `drop`, `reject`), `position`, `rulebase`, `source_is_any`, `destination_is_any`, `service_is_any`, `application_is_any`, `user_is_any`, `source_zone_is_any`, `destination_zone_is_any`, `negated`, `logged`, `log_at_end`, `has_comment`, `has_profiles`, `has_schedule`, `expired`, `services`, `service_approximated`, `shadowed`, `shadowed_by`, `redundant` |
| `rulebase` | `implicit_action`, `implicit_log`, `rule_count`, `ends_with_explicit_deny`, `final_deny_logged` |
| `context` | `unparsed_count`, `rulebase_count`, `has_admin_access` |
| `admin_access` | `ntp_count`, `syslog_count`, `aaa_count`, `has_banner`, `session_timeout`, `snmp_versions`, `local_account_count` |
| `admin_service` | `interface`, `zone`, `protocols` |
| `local_account` | `role`, `has_password` |
| `address_object` | `origin` (`user`, `shared`, `predefined`, `implicit`, `literal`, `unresolved`), `referenced`, `is_group`, `kind` |
| `service_object` | `origin`, `referenced`, `is_group`, `protocol` |

Un contrôle impossible à exprimer avec ces faits demande un nouveau fait. C'est une évolution du
moteur (code, tests, version), à proposer dans une PR dédiée.

## 5. Tester

1. Ajoutez au jeu synthétique `tests/fixtures/synthetic/audit/audit_cases.xml` un cas qui déclenche
   la règle. Utilisez uniquement les plages RFC 5737 / RFC 3849 et des noms fictifs.
2. Ajoutez le constat attendu à `EXPECTED_AUDIT_CASES` (`tests/unit/audit/test_packs.py`). Le test
   `test_every_shipped_rule_is_exercised` échoue tant qu'une règle livrée n'est vérifiée par aucun
   cas.
3. Si la règle ne peut pas se déclencher sur un import du constructeur de test (fait non modélisé),
   ajoutez-la à `NOT_EVALUABLE_ON_PANOS`, avec un cas sur un NIR modifié à la main.
4. Lancez :
   ```bash
   uv run pytest tests/unit/audit
   ```
   Le chargement des packs livrés est testé : une faute (fait inconnu, opérateur incompatible,
   identifiant en double) fait échouer la suite avec la liste des problèmes.

## 6. Versionner le pack

Toute modification d'une règle livrée fait évoluer la `version` de `pack.yaml` (versionnement
sémantique, ADR-0005) :
- **correctif** : texte, remédiation, référence ;
- **mineure** : nouvelle règle ;
- **majeure** : règle retirée, ou condition modifiée au point de changer les constats.

Mettez aussi à jour `CHANGELOG.md`.
