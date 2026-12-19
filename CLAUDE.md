# Règles pour les agents de développement (Claude Code et assimilés)

Ce fichier est lu automatiquement au début de chaque session. Le cahier des charges complet est dans
`docs/prompts/PROMPT_MAITRE.md` : **lis-le avant toute tâche**.

## Règles absolues
1. **Aucune donnée réelle** dans le dépôt : ni configuration, ni log, ni IP publique/privée réelle, ni nom d'hôte client.
   Les tests utilisent uniquement `tests/fixtures/synthetic/` (plages de documentation RFC 5737 / RFC 3849 : 192.0.2.0/24,
   198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 ; domaines `example.com/.net/.org`).
2. **Python uniquement**. Pas de JavaScript tiers sans ADR validé.
3. **Aucune dépendance nouvelle sans ADR** dans `docs/adr/`. Vérifier : maintenance active, licence, CVE (`pip-audit`).
4. **Zéro appel réseau sortant** à l'exécution.
5. **Conversion uniquement via le modèle neutre (NIR)** : `parsers/<vendor>` → `model/` → `renderers/<vendor>`.
6. Ne jamais affaiblir : `.gitignore`, `.pre-commit-config.yaml`, workflows de sécurité, `mypy --strict`, seuils de couverture.

## Conventions
- Identifiants en anglais ; commentaires, docstrings (format Google) et documentation en français.
- Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `sec:`).
- Une branche par fonctionnalité, PR obligatoire vers `main`, CI verte requise.
- Mettre à jour `CHANGELOG.md` à chaque PR.

## Commandes
```bash
uv sync                      # installer l'environnement
uv run pre-commit install    # activer les garde-fous locaux
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run pytest
uv export --locked --all-groups --no-emit-project --format requirements-txt -o /tmp/req.txt && uv run pip-audit --strict --disable-pip --require-hashes -r /tmp/req.txt
uv run bandit -r src -c pyproject.toml
```

## Méthode
Travailler par phase (voir §11 du prompt maître). À la fin de chaque phase : s'arrêter, résumer, attendre validation.
