# fwaudit — règles permanentes

Application web d'audit de configurations firewall, hors ligne, interface en français.
V1 : Palo Alto PAN-OS et Panorama. Phases, décisions et avancement : `docs/PLAN.md` (à lire d'abord).
Menaces : `docs/securite/modele-menaces.md`. L'ancien cahier des charges et les ADR ne font plus foi.

## Méthode
- Une phase à la fois : code, tests, `docs/PLAN.md` à jour, bilan de 10 lignes max, puis STOP.
- Ne rien supprimer hors de la liste approuvée dans `docs/PLAN.md`.
- Lire seulement les fichiers utiles ; modifier par diffs ciblés ; sorties de tests limitées aux échecs.
- Question seulement si la réponse change l'architecture ou la sécurité ; sinon, le plus simple, noté au plan.

## Sécurité (bloquant)
- Aucune CVE haute ou critique, image et paquets système compris. Vérifier au scanner, jamais de mémoire.
  Aucune exception sur ces niveaux. Versions et empreintes verrouillées.
- Aucun appel réseau sortant à l'exécution, ni ressource externe.
- Aucun sous-processus, shell, `eval`, `exec`, `pickle`, code généré, ni exécution depuis un répertoire
  temporaire. Ne jamais chercher à contourner un EDR ou une liste blanche.
- Imports hostiles : XML par `core/xml.py` seulement (ni DTD ni entités) ; archives lues en mémoire, bornées ;
  limites configurables.
- Secrets des configurations : remplacés par une référence dès la lecture ; jamais dans l'interface, les logs
  ni les exports. Fichiers sources chiffrés au repos.
- Autorisation vérifiée côté serveur sur chaque route, par projet, et testée. CSRF sur chaque écriture.
- CSP stricte : ni script ni style en ligne. HTMX local, `allowEval: false`, sans `hx-on`.
- Formules neutralisées dans les exports CSV et Excel.
- Ne jamais affaiblir `.gitignore`, pre-commit, la CI de sécurité, `mypy --strict` ou les seuils de
  couverture ; ne jamais désactiver un test pour faire passer la CI.

## Données
- Aucune donnée réelle dans le dépôt : fixtures synthétiques dans `tests/fixtures/synthetic/` seulement,
  adresses RFC 5737 et RFC 3849, domaines `example.com/.net/.org`.
- Référentiels : catalogue versionné dans `docs/referentiels/`. Un PDF n'y entre que si sa licence, lue dans le
  document, l'autorise. `docs/ref/` reste hors Git pour les autres ; ne jamais recopier leur texte.
- N'inventer ni exigence ni numéro ; sans source, `reference_a_verifier: true`.

## Périmètre
- Aucun autre constructeur ni conversion. Un parseur implémente `parsers/base.py` et produit le modèle
  neutre `model/` ; l'audit et l'interface ne lisent que ce modèle.
- Aucune connexion ni écriture vers un équipement.
- Un élément non reconnu ou une référence non résolue est signalé, jamais ignoré. Doute : « indéterminé ».

## Dépendances
- Aucune nouvelle dépendance sans une ligne de justification dans `docs/PLAN.md` et accord préalable.
- Ni Node, ni CDN, ni navigateur headless.

## Conventions
- Identifiants en anglais ; commentaires, docstrings (format Google) et documentation en français.
- Conventional Commits. Une branche, PR vers `main`, CI verte. `CHANGELOG.md` à chaque PR.
- Ligne de 100 caractères, complexité 10 au plus. Couverture ≥ 85 %, ≥ 95 % sur auth, model, audit, parsers.

## Commandes
```bash
uv sync && uv run pre-commit install
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run pytest -q --tb=short
uv run bandit -q -r src -c pyproject.toml
uv export --locked --all-groups --no-emit-project --format requirements-txt -o /tmp/req.txt -q
uv run pip-audit --strict --disable-pip --require-hashes -r /tmp/req.txt
```
