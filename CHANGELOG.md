# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) — versionnement sémantique.

## [Non publié]
### Ajouté
- Initialisation du dépôt : structure, garde-fous de confidentialité, CI qualité et sécurité, prompt maître, ADR-0001.
- Phase 0 : décisions de cadrage, relevé des versions, périmètre v1 et matrice RBAC (`docs/phase0/`).
- ADR-0002 à ADR-0010 (statut « proposé ») : stack, dépendances, NIR détaillé, mise à jour hors ligne,
  interface sans JavaScript, tâches longues et logs volumineux, isolation des imports, déploiement,
  clé de signature.
- Modèle de menaces STRIDE (`docs/securite/modele-menaces.md`).
- Tests du hook anti-données réelles ; `uv.lock`.

### Modifié
- Actions GitHub et hooks pre-commit épinglés par SHA et mis à jour ; uv épinglé ; lockfile obligatoire en CI.
- Hook anti-données réelles : détection des adresses IPv6 hors plage de documentation.

### Corrigé
- `pip-audit --strict` en CI échouait sur le paquet local : l'audit porte désormais sur l'ensemble figé par `uv.lock`.
- Suppression de `src/__init__.py`, incompatible avec le layout `src/`.
