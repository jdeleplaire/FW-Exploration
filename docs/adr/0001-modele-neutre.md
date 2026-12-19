# ADR-0001 — Conversion via un modèle neutre (NIR)

- **Statut :** accepté — schéma détaillé produit en phase 2 (`docs/nir/`, NIR 1.0.0)
- **Date :** 2026-12-19

## Contexte
L'application doit convertir des configurations entre 5 constructeurs et auditer chacune d'elles.
Des traducteurs directs nécessiteraient 20 traducteurs (5 × 4) et dupliqueraient la logique d'audit.

## Décision
Toute configuration est normalisée dans une **représentation intermédiaire neutre (NIR)** :
`parseur constructeur → NIR → renderer constructeur`. Soit 5 parseurs + 5 renderers.
Les audits génériques (ANSSI, hygiène de politique) s'exécutent sur le NIR.

## Exigences
- NIR versionné (semver), schéma Pydantic v2 + JSON Schema exporté.
- Sans perte : `source_ref` et `vendor_extensions` sur chaque élément.
- Rapport de conversion listant les éléments non traduisibles et leur criticité.
- Tests aller-retour par constructeur et tests par propriétés sur les opérations ensemblistes.

## Conséquences
- (+) Ajout d'un constructeur = 1 parseur + 1 renderer ; audits génériques réutilisés.
- (−) Le NIR doit être conçu avec soin dès le départ ; ses évolutions imposent des migrations versionnées.
