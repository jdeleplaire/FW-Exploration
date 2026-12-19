# Contribuer

## Mise en place
```bash
uv sync --all-groups
uv run pre-commit install
```

## Flux de travail
1. Créer une branche depuis `main` : `feat/<sujet>`, `fix/<sujet>`, `sec/<sujet>`.
2. Commits au format **Conventional Commits**.
3. Ouvrir une PR ; la CI (qualité + sécurité) doit être verte ; une relecture est obligatoire.
4. Mettre à jour `CHANGELOG.md`.

## Données de test — règle impérative
- **Interdit** : toute configuration, log, export ou capture provenant d'un environnement réel, même « anonymisé ».
- **Autorisé** : fichiers écrits à la main ou générés, dans `tests/fixtures/synthetic/`, utilisant uniquement
  les plages de documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) et `example.com`.

## Ajouter une dépendance
Rédiger un ADR (`docs/adr/NNNN-titre.md`) : besoin, alternatives, licence, maintenance, historique CVE.

## Qualité attendue
Typage strict, docstrings (format Google, en français), tests, couverture ≥ 85 %.
