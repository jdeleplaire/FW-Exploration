# Modèle neutre (NIR) — version 1.0.0

Le NIR est la représentation commune à tous les constructeurs (ADR-0001, ADR-0004). Parseurs,
audit, conversion et durcissement ne manipulent que lui (C9).

- Code : `src/fwaudit/model/`
- Schéma JSON : [`schema-1.0.0.json`](schema-1.0.0.json), régénéré par
  `uv run fwaudit export-nir-schema`. Un test échoue si le fichier n'est plus à jour.

## Organisation du code

| Module | Rôle |
|---|---|
| `intervals.py` | Ensembles d'intervalles d'entiers canoniques (adresses, ports) |
| `boxes.py` | Réunions de pavés multidimensionnels, algèbre exacte (services) |
| `addresses.py` | Ensembles d'adresses : IPv4, IPv6, éléments opaques (FQDN, masques non contigus), « any » |
| `services.py` | Ensembles de services : protocole × ports source × ports destination × ICMP |
| `base.py` | `NirElement` : identifiant déterministe, nom d'origine, `source_ref`, `vendor_extensions` |
| `objects.py` | Interfaces, zones, objets et groupes d'adresses et de services, applications, identités, secrets |
| `policy.py` | Règles, bases de règles (sémantique explicite), NAT, routes, administration, contextes, équipements |
| `index.py` | Résolution des références, détection des références pendantes et des cycles |
| `document.py` | `NirDocument` (toujours valide), JSON canonique, migrations, schéma JSON |
| `equivalence.py` | `nir_equivalent` pour les tests aller-retour |
| `report.py` | Rapport de conversion (pertes et blocages, jamais silencieux) |

## Choix à connaître

- **Pas de liste vide ambiguë** : une règle porte soit une liste non vide de références, soit
  `"any"` explicitement.
- **Document toujours valide** : identifiants uniques, références existantes et du bon type,
  groupes sans cycle. Sinon, la construction échoue avec la liste des anomalies.
- **Éléments opaques prudents** : un FQDN n'est jamais résolu (C5). Il n'est couvert que par
  lui-même ou par « any ». L'inclusion ne conclut jamais à tort qu'un ensemble en couvre un autre.
- **Grands ensembles** : la cardinalité IPv6 dépasse `sys.maxsize`. On utilise la propriété
  `cardinality`, jamais `len()`.
- **Ordre** : l'ordre des règles est significatif ; celui des objets, des membres de groupes et
  des étiquettes ne l'est pas (voir `equivalence.py`).

## Tests

`tests/unit/model/` : tests par propriétés (hypothesis). Les opérations ensemblistes sont
comparées à une implémentation naïve sur de petits univers, et les lois de l'algèbre d'ensembles
sont vérifiées. Les documents aléatoires valides servent à l'aller-retour JSON, à l'équivalence et
à la résolution des groupes. En CI, le profil `HYPOTHESIS_PROFILE=ci` explore 300 exemples par
propriété.
