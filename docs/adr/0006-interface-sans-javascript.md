# ADR-0006 — Interface web sans JavaScript

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
C1 : Python uniquement ; tout JavaScript tiers exige un ADR. Décision Q2 : aucun JavaScript en v1.
La CSP doit être stricte, sans source externe.

## Décision
- Pages rendues côté serveur par Jinja2 (autoescape), CSS **local** écrit dans le projet, aucune
  police ni icône distante (icônes en SVG intégré ou en caractères).
- **CSP :** `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self';
  frame-ancestors 'none'; base-uri 'none'` ; **pas** de `script-src`, donc aucun script exécutable,
  même injecté (défense en profondeur contre le XSS).
- Interactions par **formulaires** `GET` (filtres, pagination, tri) et `POST` (actions), avec le
  motif POST/redirection/GET ; jeton CSRF synchronisé dans chaque formulaire `POST`, en plus de
  `SameSite=Strict`.
- Grands tableaux (règles, constats, logs agrégés) : pagination, tri et filtres **côté serveur**,
  avec des liens permanents (l'URL décrit la vue).
- Diff de durcissement et de conversion : calculé en Python et rendu en HTML (tableau côte à côte,
  classes CSS) ; sections dépliables avec `<details>`/`<summary>`.
- Progression des tâches longues : page d'état avec `<meta http-equiv="refresh">` à intervalle
  raisonnable, arrêté quand la tâche est terminée.
- Confirmation des actions sensibles (approbation, suppression, export) : page de confirmation
  dédiée, et non une boîte de dialogue JavaScript.
- i18n (Q7) : chaînes de l'interface externalisées dans un catalogue Python (dictionnaires par
  langue), français seul en v1. Pas de dépendance `Babel` en v1.
- Accessibilité : HTML sémantique, conforme autant que possible au RGAA (formulaires étiquetés,
  contrastes).

## Options écartées
- **htmx vendorisé** : meilleure ergonomie, mais JavaScript tiers et `script-src 'self'` nécessaire ;
  à réexaminer par ADR après la v1 si un besoin bloquant est démontré.
- **Application monopage** : contraire à C1.

## Conséquences
- (+) Surface d'attaque côté client minimale, CSP la plus stricte possible, aucun composant JS à
  maintenir ni à auditer (C7).
- (−) Ergonomie moins fluide : rechargements de page, pas d'édition en ligne ni de progression en
  temps réel.
