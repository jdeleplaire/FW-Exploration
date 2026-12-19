# ADR-0002 — Stack technique

- **Statut :** proposé
- **Date :** 2026-12-19
- **Décideurs :** porteur du projet (validation), agent de développement (proposition)

## Contexte
Contraintes concernées : C1 (Python uniquement), C2 (dépendances fiables et peu nombreuses), C5 (hors
ligne), C7 (zéro CVE), C8 (composants récents). Versions relevées dans `docs/phase0/versions.md`.

## Options envisagées
1. **FastAPI + Jinja2 + SQLAlchemy/Alembic + PostgreSQL** (proposition du prompt maître).
   (+) Pydantic partagé entre API et NIR, typage natif, très large adoption.
   (−) FastAPI est orienté API : l'interface HTML demande un peu de structure (formulaires, CSRF).
2. **Django** : authentification, ORM, migrations, formulaires et CSRF intégrés.
   (+) Moins de briques à assembler. (−) ORM et modèle d'administration imposés, couplage fort avec la
   base contraire à l'architecture hexagonale, deuxième système de validation à côté de Pydantic.
3. **Litestar** : comparable à FastAPI, adoption nettement plus faible (C2).

## Décision
Option 1, avec les choix suivants :

| Besoin | Choix | Justification courte |
|--------|-------|----------------------|
| Langage | **Python 3.15** | Dernière version stable ; wheels `cp315` disponibles pour toutes les dépendances compilées. |
| Web / API | FastAPI (API `/api/v1`) + routes HTML dans la même application | Un seul processus, une seule couche de permissions. |
| Serveur ASGI | Uvicorn **sans extras**, derrière nginx | Surface minimale. |
| Templates | Jinja2, autoescape activé partout | Rendu serveur, aucun JS (ADR-0006). |
| Validation / NIR | Pydantic v2 | Schémas versionnés et export JSON Schema (ADR-0004). |
| Persistance | PostgreSQL 19, SQLAlchemy 2.1, Alembic, psycopg 3 | SQLite uniquement pour certains tests unitaires de l'adaptateur. |
| Tâches longues | **File interne sur PostgreSQL** (`SELECT … FOR UPDATE SKIP LOCKED`) | Aucun broker supplémentaire (ADR-0007). |
| XML | lxml via une fabrique unique de parseur durci | Voir ADR-0008. |
| Crypto | `cryptography` : Ed25519 (mises à jour), AES-256-GCM (secrets au repos), **Argon2id** (mots de passe) | Une seule bibliothèque crypto, pas d'`argon2-cffi` si Argon2id est validé sur 3.15. |
| TOTP | Implémentation interne RFC 6238 (`hmac`, `hashlib`) | Q11 ; une dépendance de moins. |
| Sessions | Côté serveur : jeton aléatoire opaque (`secrets`), empreinte stockée en base | Pas de cookie signé, donc pas d'`itsdangerous`. |
| Configuration | `tomllib` + variables d'environnement, validées par Pydantic | Pas de `pydantic-settings`. |
| Journalisation | `logging` standard, formateur JSON interne | Pas de `structlog`. |
| Règles d'audit | YAML via PyYAML `safe_load`, validé par un schéma Pydantic | À confirmer en phase d'audit. |
| Rapports PDF | **Reporté** à la phase d'audit (ADR dédié : reportlab, WeasyPrint, fpdf2) | Pas nécessaire avant. |
| Outillage | uv, ruff, mypy `--strict`, pytest, pytest-cov, hypothesis, bandit, pip-audit, pre-commit, cyclonedx-bom | Déjà présents dans le dépôt. |

Les fiches individuelles des dépendances d'exécution (licence, maintenance, CVE) sont dans l'ADR-0003.

## Architecture logique
- **Domaine** (`model/`, `audit/`, `hardening/`, `parsers/`, `renderers/`, `logs/` hors stockage) :
  Python pur et Pydantic, sans import de `db/`, `api/` ou `web/`. Une règle d'architecture testée
  (analyse des imports) empêche ces dépendances.
- **Ports** : `Protocol` (ex. `ConfigRepository`, `JobQueue`, `BlobStore`, `Clock`).
- **Adaptateurs** : `db/` (SQLAlchemy), `api/` et `web/` (FastAPI), `cli/`, `updates/`.
- **Processus** : `fwaudit-web` (Uvicorn), `fwaudit-worker` (file de tâches, lance les sous-processus
  de parsing isolés), `fwaudit` (CLI d'administration).

## Conséquences
- (+) 9 dépendances d'exécution directes seulement (voir ADR-0003).
- (+) Une seule pile de validation (Pydantic) de l'import jusqu'à l'API.
- (−) CSRF, formulaires et gestion de session sont à écrire et à tester dans le projet (périmètre
  connu, couvert par l'ASVS).
- Révision : si Argon2id de `cryptography` n'est pas utilisable en 3.15, ajout d'`argon2-cffi` par
  avenant à l'ADR-0003.
