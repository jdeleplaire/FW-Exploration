# ADR-0003 — Dépendances d'exécution (fiches C2)

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19
- **Décideurs :** porteur du projet

## Contexte
C2 impose un ADR court par dépendance. Pour limiter le nombre de documents, chaque dépendance directe
fait l'objet d'une **fiche** ci-dessous, avec les champs du modèle d'ADR. Toute dépendance ajoutée plus
tard fera l'objet d'un avenant à ce document ou d'un nouvel ADR.

Les historiques CVE sont **résumés** de mémoire et doivent être revérifiés dans la base OSV au moment
de l'acceptation (`reference_a_verifier: true`) ; le contrôle bloquant reste `pip-audit` en CI.

## Liste retenue (11 dépendances directes)

État en phase 3 : toutes installées (`lxml` ajoutée avec le premier parseur XML).

### fastapi
- **Besoin :** API REST `/api/v1` et routage des pages HTML.
- **Alternatives :** Django (couplage ORM), Litestar (adoption plus faible), Starlette seul (perte de
  la validation Pydantic intégrée).
- **Licence :** MIT. **Dernière release :** 0.168.3 (2026-12-17), rythme mensuel ou plus.
- **Mainteneurs :** Sebastián Ramírez et l'organisation `fastapi`.
- **CVE :** vulnérabilités historiques surtout dans les dépendances (Starlette, python-multipart :
  dénis de service sur le multipart), corrigées en quelques jours.
- **Hors ligne :** oui. **Attention :** dépend d'`opentelemetry-api` (API sans effet sans SDK) ; une
  vérification en CI interdit l'apparition d'un SDK ou d'un exportateur OpenTelemetry.

### uvicorn (sans extras)
- **Besoin :** serveur ASGI. **Alternatives :** Hypercorn (adoption moindre), Granian (cœur en Rust,
  plus jeune).
- **Licence :** BSD-3-Clause. **Release :** 0.58.0 (2026-12-16). **Mainteneurs :** Encode / Kludex.
- **CVE :** injections de journal et d'en-têtes corrigées en 2020. **Hors ligne :** oui.

### python-multipart
- **Besoin :** formulaires HTML et téléversement de fichiers (requis par FastAPI).
- **Licence :** Apache-2.0. **Release :** 0.0.37 (2026-12-18). **Mainteneur :** Kludex.
- **CVE :** dénis de service (ReDoS, parsing) en 2024, corrigés rapidement. Limites de taille
  appliquées en plus par nginx et par l'application. **Hors ligne :** oui.

### jinja2 — **exception C2 demandée**
- **Besoin :** templates HTML rendus côté serveur (C1). **Alternatives :** Mako (amené par Alembic
  mais moins sûr par défaut : pas d'autoescape), Chameleon (adoption faible).
- **Licence :** BSD-3-Clause. **Dernière release :** 3.1.6 (2025-03-05), soit **plus de 12 mois**.
- **Mainteneurs :** organisation Pallets (Flask, Werkzeug, Click), dépôt actif.
- **CVE :** échappements du bac à sable corrigés en 3.1.5 et 3.1.6. Le projet n'utilise **pas** le bac à
  sable et ne compile jamais de template fourni par un utilisateur.
- **Justification de l'exception :** absence de nouvelle release liée à la stabilité, et non à un
  abandon ; aucune vulnérabilité connue sur 3.1.6. **Expiration :** revue à chaque release de
  `fwaudit` ; levée si aucune activité de maintenance n'est constatée sur 18 mois.

### pydantic
- **Besoin :** NIR, validation de l'API et de la configuration, schémas JSON.
- **Licence :** MIT. **Release :** 2.14.4 (2026-11-19). **Mainteneurs :** Pydantic Services.
- **CVE :** ReDoS sur la validation d'e-mail en 2024, corrigé. **Hors ligne :** oui.

### sqlalchemy
- **Besoin :** ORM et constructeur de requêtes paramétrées. **Alternatives :** SQL brut via psycopg
  (plus de code), Django ORM.
- **Licence :** MIT. **Release :** 2.1.10 (2026-12-04). **Mainteneur :** Mike Bayer et équipe.
- **CVE :** injections SQL anciennes (2019) via des paramètres textuels non liés ; règle de codage :
  jamais de `text()` construit par concaténation. **Hors ligne :** oui.

### alembic
- **Besoin :** migrations de schéma, rejouées par le processus de mise à jour (ADR-0005).
- **Licence :** MIT. **Release :** 1.20.1 (2026-10-22). **Mainteneurs :** équipe SQLAlchemy.
- **CVE :** aucune connue. **Hors ligne :** oui. Amène `mako` (transitif, utilisé seulement pour
  générer les fichiers de migration en développement).

### psycopg (3, avec `psycopg-binary` et `psycopg-pool`)
- **Besoin :** pilote PostgreSQL, `COPY` en flux pour l'ingestion des logs (ADR-0007).
- **Alternatives :** asyncpg (Apache-2.0, mais pas de prise en charge synchrone ; COPY moins
  souple avec SQLAlchemy), psycopg2 (ancienne génération).
- **Licence :** **LGPL-3.0-only**. Acceptée : bibliothèque importée dynamiquement et non modifiée ;
  le logiciel propriétaire n'est pas une œuvre dérivée au sens de la LGPL. La copie de la licence est
  fournie avec la livraison et l'utilisateur peut remplacer la bibliothèque (wheel séparé).
- **Release :** 3.3.10 (2026-12-08). **Mainteneur :** Daniele Varrazzo.
- **CVE :** aucune connue sur la branche 3. **Hors ligne :** oui.

### lxml (ajoutée au verrou en phase 3)
- **Besoin :** configurations PAN-OS et Junos XML. **Alternatives :** `xml.etree` (protections
  incomplètes contre l'explosion d'entités selon la version d'expat), defusedxml (non maintenu).
- **Licence :** BSD-3-Clause. **Release :** 6.2.1 (2026-11-29). **Mainteneur :** Stefan Behnel.
- **CVE :** surtout via la libxml2 embarquée, corrigées par de nouvelles wheels. Usage **uniquement**
  via `fwaudit.core.xml.safe_parser()` (`resolve_entities=False`, `no_network=True`,
  `huge_tree=False`, `load_dtd=False`), tests XXE et « billion laughs » obligatoires.

### cryptography
- **Besoin :** Ed25519, AES-256-GCM, Argon2id, HKDF. **Alternatives :** PyNaCl (pas d'Argon2id
  paramétrable aussi simplement), argon2-cffi (repli pour Argon2id uniquement).
- **Licence :** Apache-2.0 OR BSD-3-Clause. **Release :** 51.0.1 (2026-12-04). **Mainteneurs :**
  Python Cryptographic Authority.
- **CVE :** principalement via OpenSSL embarqué, corrigées en quelques jours. **Hors ligne :** oui.

## Dépendances de développement (hors livraison)
Outils de qualité déjà listés dans le `pyproject.toml` initial (ruff, mypy, pytest, pytest-cov,
hypothesis, bandit, pip-audit, pre-commit, cyclonedx-bom), plus :

### httpx2 (ajout phase 1)
- **Besoin :** client HTTP utilisé par le `TestClient` de Starlette pour les tests de bout en bout.
  Starlette 1.11 déprécie `httpx` au profit de `httpx2`.
- **Licence :** BSD-3-Clause. **Release :** 2.18.1 (2026-12-07). **Hors ligne :** oui (le client de
  test n'ouvre aucune connexion réseau, ce que vérifie le garde-fou des tests).
- **Livraison :** aucune (groupe `dev`, absent des wheels et des images).

### types-lxml (ajout phase 3)
- **Besoin :** annotations de type de lxml, qui n'en fournit pas ; indispensable pour garder
  `mypy --strict` sans exception sur le module `fwaudit.core.xml`.
- **Licence :** Apache-2.0. **Release :** 2026.2.16 (2026-02-17). **Mainteneur :** Abel Cheung
  (projet `lxml-stubs` communautaire, suivi des versions de lxml).
- **Livraison :** aucune (groupe `dev`, fichiers `.pyi` seulement, aucun code exécuté).

### pyyaml (ajout phase 4)
- **Besoin :** lecture des règles d'audit déclaratives (§9 du prompt maître). Uniquement
  `yaml.safe_load` sur des fichiers bornés en taille ; le contenu est ensuite validé par le schéma
  Pydantic des règles (ADR-0013). Aucune écriture YAML, aucun chargeur complet.
- **Licence :** MIT. **Release :** 6.0.5 (2026-12-15). **Mainteneurs :** équipe YAML (projet
  `yaml/pyyaml`), publications régulières. **CVE :** les CVE historiques (CVE-2017-18342,
  CVE-2020-1747, CVE-2020-14343) visent le chargeur complet, jamais utilisé ici ; `safe_load`
  uniquement, imposé par un test d'architecture.
- **Hors ligne :** oui. Extension C facultative (`_yaml`, libyaml) ; repli pur Python sinon.

### types-pyyaml (ajout phase 4)
- **Besoin :** annotations de type de PyYAML, pour `mypy --strict` sans exception.
- **Licence :** Apache-2.0. **Release :** 6.0.12.20261220. **Mainteneurs :** projet typeshed.
- **Livraison :** aucune (groupe `dev`, fichiers `.pyi` seulement).

## Dépendances prévues plus tard (ADR à venir)
- **Bibliothèque PDF** : non retenue en phase 4. reportlab et fpdf2 entraînent Pillow ; un
  générateur PDF minimal interne est proposé à la place (ADR-0014, à valider).

## Écartées
`defusedxml` (non maintenu), `itsdangerous` (inutile avec des sessions côté serveur), `pyotp` (Q11),
`pydantic-settings` et `structlog` (bibliothèque standard suffisante), `procrastinate`, Celery,
Redis (ADR-0007).

## Conséquences
- Contrôle CI à ajouter en phase 1 : comparaison de la liste des dépendances directes du
  `pyproject.toml` avec la liste de cet ADR (échec si une dépendance n'a pas de fiche).
