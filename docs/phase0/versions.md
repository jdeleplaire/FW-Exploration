# Phase 0 — Relevé des versions (contrainte C8)

- **Date du relevé :** 2026-12-19
- **Méthode :** API JSON de PyPI (version, date, licence, wheels disponibles, vulnérabilités connues
  sur la dernière version) et étiquettes des dépôts officiels (`git ls-remote`). Ce relevé est à
  **refaire à chaque release** ; il ne remplace pas `pip-audit` en CI.

## Plateforme

| Composant | Dernière version relevée | Choix proposé | Remarque |
|-----------|--------------------------|---------------|----------|
| Python | 3.15.3 (branche 3.14 : 3.14.11) | **3.15** | Toutes les dépendances compilées candidates publient des wheels `cp315` (voir ci-dessous). Le pyproject reste à `>=3.13` jusqu'à l'acceptation de l'ADR-0002, puis passe à `>=3.15`. |
| PostgreSQL | 19.0 (branche 18 : 18.7) | **19** | Dernière version majeure. Si un correctif 19.x manque au moment de la release 1.0, repli possible sur 18 (supportée jusqu'en 2030) par ADR. |
| Distribution de référence | Debian 13 (trixie) | Debian 13 | Voir ADR-0009. |
| uv | 0.14.0 | 0.14.0 (épinglé en CI) | |

## Dépendances d'exécution candidates

`C2` exige une release de moins de 12 mois. Colonne « 12 mois » : ✅ conforme, ⚠️ exception à
justifier, ❌ écartée.

| Paquet | Version | Date | Licence | cp315 | 12 mois | Décision |
|--------|---------|------|---------|-------|---------|----------|
| fastapi | 0.168.3 | 2026-12-17 | MIT | pur Python | ✅ | Retenu |
| starlette (transitif) | 1.11.1 | 2026-12-18 | BSD-3-Clause | pur Python | ✅ | Transitif de FastAPI |
| pydantic / pydantic-core | 2.14.4 / 2.50.5 | 2026-11-19 | MIT | ✅ | ✅ | Retenu |
| uvicorn (sans extras) | 0.58.0 | 2026-12-16 | BSD-3-Clause | pur Python | ✅ | Retenu ; **pas** l'extra `[standard]` (uvloop, httptools, watchfiles inutiles) |
| python-multipart | 0.0.37 | 2026-12-18 | Apache-2.0 | pur Python | ✅ | Retenu (formulaires et upload, requis par FastAPI) |
| jinja2 | 3.1.6 | 2025-03-05 | BSD-3-Clause | pur Python | ⚠️ | Retenu **avec exception** : projet Pallets activement maintenu, API stable, sans alternative crédible ; voir ADR-0003 |
| markupsafe (transitif) | 3.0.4 | 2026-10-02 | BSD-3-Clause | ✅ | ✅ | Transitif de Jinja2 |
| sqlalchemy | 2.1.10 | 2026-12-04 | MIT | ✅ | ✅ | Retenu |
| alembic | 1.20.1 | 2026-10-22 | MIT | pur Python | ✅ | Retenu (amène `mako`) |
| psycopg (+ binary, pool) | 3.3.10 | 2026-12-08 | LGPL-3.0-only | ✅ | ✅ | Retenu (LGPL justifiée) |
| lxml | 6.2.1 | 2026-11-29 | BSD-3-Clause | ✅ | ✅ | Retenu, **toujours** via la fabrique de parseur durci |
| cryptography | 51.0.1 | 2026-12-04 | Apache-2.0 OR BSD-3-Clause | ✅ (abi3) | ✅ | Retenu : Ed25519, AES-GCM **et Argon2id** (OpenSSL 4.1 embarqué) |
| pyyaml | 6.0.5 | 2026-12-15 | MIT | ✅ | ✅ | Proposé pour la phase d'audit (`safe_load` uniquement) |
| defusedxml | 0.7.1 | 2021-03-08 | PSF | — | ❌ | Écarté (non maintenu) : durcissement de lxml à la place |
| itsdangerous | 2.2.0 | 2024-04-16 | BSD-3-Clause | — | ❌ | Écarté : sessions côté serveur, jeton aléatoire opaque |
| argon2-cffi | 25.1.0 | 2025-06-03 | MIT | — | ⚠️ | Écarté si Argon2id de `cryptography` est validé sur 3.15 (repli possible) |
| pyotp | 2.12.5 | 2026-12-10 | MIT | — | ✅ | Écarté (Q11 : TOTP interne) |
| pydantic-settings, structlog | — | — | MIT | — | ✅ | Écartés : la bibliothèque standard suffit (minimiser C2) |
| procrastinate | 3.12.0 | 2026-11-19 | MIT | — | ✅ | Écarté au profit d'une file interne (ADR-0007) |

### Points d'attention relevés

1. **FastAPI dépend désormais de `opentelemetry-api`** (relevé lors d'une installation d'essai).
   L'API seule est une coquille sans effet tant qu'aucun SDK ni exportateur n'est installé : aucun
   flux réseau. Le test « aucune connexion sortante » (C5) et une vérification en CI qu'aucun paquet
   `opentelemetry-sdk` ou `opentelemetry-exporter-*` n'apparaît dans `uv.lock` couvriront ce risque.
2. **Argon2id via `cryptography`** fonctionne en Python 3.13 (essai réalisé). Sur la pré-version
   3.15.0b4 disponible dans l'environnement de développement, l'import échoue : à **revérifier sur
   Python 3.15 final** en phase 1 (image officielle). Repli : `argon2-cffi` avec exception ADR.
3. Dépendances transitives anciennes (ex. `h11` 0.16.0, 2025-04) : non soumises à la règle des
   12 mois (C2 vise les dépendances directes), mais suivies par `pip-audit` et Dependabot.

## Outillage de développement (versions épinglées en phase 0)

| Outil | Version | Épinglage |
|-------|---------|-----------|
| actions/checkout | v7.0.1 | SHA `3d3c42e5…` |
| actions/setup-python | v7.1.0 | SHA `6d4fd22b…` |
| actions/upload-artifact | v7.0.2 | SHA `cf430e03…` |
| github/codeql-action | v4.39.7 | SHA `536ab0cf…` |
| astral-sh/setup-uv | v10.4.2 | SHA `36300bab…` |
| pre-commit-hooks | v6.0.0 | SHA `3e8a8703…` |
| gitleaks | v8.30.1 | SHA `83d9cd68…` |
| ruff (pre-commit et dev) | 0.17.8 | SHA `580f4ecf…` / `uv.lock` |
| mypy | 2.5.0 | `uv.lock` |
| pytest / pytest-cov / hypothesis | 9.2.0 / 7.1.0 / 6.177.1 | `uv.lock` |
| bandit / pip-audit / pre-commit / cyclonedx-bom | 1.9.4 / 2.10.1 / 4.7.0 / 9.0.2 | `uv.lock` |
| Scanner d'image (Grype / Trivy) | 0.124.0 / 0.77.0 | choix en phase 1 (ADR-0009) |
