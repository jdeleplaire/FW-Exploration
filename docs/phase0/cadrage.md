# Phase 0 — Décisions de cadrage

- **Date :** 2026-12-19
- **Source :** réponses du porteur du projet aux questions ouvertes de la phase 0 (§13 du prompt maître).

Ce document trace les réponses obtenues et, lorsque la réponse était un simple « ok » à une question
sans recommandation précise, **l'hypothèse que l'agent a retenue**. Les hypothèses marquées
**[HYPOTHÈSE]** restent modifiables tant que l'ADR correspondant n'est pas accepté.

| # | Sujet | Réponse | Décision retenue | ADR |
|---|-------|---------|------------------|-----|
| Q1 | Durcissement | ok | Fragment correctif en syntaxe native, diff, justification par changement, approbation à 4 yeux, export seul. **Jamais de push sur un équipement.** | 0004, 0006 |
| Q2 | Interface | ok | Aucun JavaScript en v1 (rendu serveur Jinja2, formulaires POST, pagination serveur). | 0006 |
| Q3 | Distribution Linux | ok | **[HYPOTHÈSE]** Distribution de référence **Debian 13 (trixie)** ; livraison Linux sous forme d'archive autonome (wheelhouse + venv + unité systemd), pas de `.deb`/`.rpm` en v1. RHEL 10 testée en v1.1 si besoin. | 0009 |
| Q4 | Mise à jour en mode Docker | ok | L'interface vérifie et prépare ; une CLI exécutée sur l'hôte applique. Packs de règles applicables depuis l'interface dans les deux modes. | 0005 |
| Q5 | Homologation | ok | **[HYPOTHÈSE]** Aucun cadre précis imposé à ce stade : conception alignée sur l'ASVS niveau 2 et sur le guide ANSSI des mécanismes cryptographiques, sans viser formellement une CSPN. À réviser si un cadre (CSPN, DR) est fixé. | 0002, menaces |
| Q6 | Licence / dépôt | ok | Logiciel propriétaire, dépôt privé, GitHub Advanced Security disponible (CodeQL conservé). Les dépendances LGPL importées dynamiquement (ex. psycopg) sont acceptées, avec justification dans l'ADR de la dépendance. | 0003 |
| Q7 | Langue | ok | Identifiants en anglais ; commentaires, docstrings et documentation en français ; interface en français avec chaînes externalisées (i18n prête). | 0006 |
| Q8 | Git | ok | Archive importée en premier commit sur la branche de travail ; PR vers `main` à la demande du porteur. | — |
| Q9 | Périmètres | ok | **[HYPOTHÈSE]** Hiérarchie **fixe à 3 niveaux** client > site > projet ; un droit accordé sur un nœud vaut pour ses descendants ; les rôles sont attribués **par périmètre** (liaison utilisateur × rôle × périmètre). | phase 1 |
| Q10 | LDAP/AD | ok | Après la v1. | — |
| Q11 | TOTP | ok | Implémentation interne RFC 6238 (bibliothèque standard), testée sur les vecteurs de la RFC. | 0003 |
| Q12 | PostgreSQL | **fourni avec la solution** | PostgreSQL embarqué dans la livraison : conteneur dédié en mode Docker, paquets PGDG fournis hors ligne en mode Linux. | 0009 |
| Q13 | Volumétrie | **plus de 100 Go de logs par jour** | Facteur dimensionnant majeur : les logs bruts ne sont **pas** stockés ligne à ligne en base ; ingestion en flux, agrégation, partitionnement par jour. | 0007 |
| Q14 | Logs | **dès la V0** | **[À CONFIRMER]** Interprétation retenue : l'import de fichiers de logs fait partie de la **première version utilisable**, et pas d'une phase tardive. La phase « Logs » est avancée juste après le premier constructeur (voir plan révisé ci-dessous). La collecte réseau (syslog) reste hors périmètre. | 0007 |
| Q15 | Clé de signature | ok | **[HYPOTHÈSE]** Clé détenue par le porteur du projet, générée et utilisée sur un poste hors ligne, stockée sur un token matériel ; plusieurs clés publiques embarquées pour la rotation. | 0010 |
| Q16 | Référentiels | ok | **[HYPOTHÈSE]** Pas de documents fournis : l'agent référencera les guides publics ANSSI et constructeurs. Toute règle dont la référence exacte n'est pas vérifiée porte `reference_a_verifier: true`. | phase 4 |
| Q17 | Premier constructeur | ok | PAN-OS. | — |

## Plan de phases révisé (proposition, suite à Q13/Q14)

| Phase | Contenu | Changement |
|-------|---------|-----------|
| 0 | Cadrage | — |
| 1 | Socle | + squelette de la file de tâches PostgreSQL (nécessaire aux imports de logs) |
| 2 | NIR | — |
| 3 | PAN-OS (config) | — |
| **4** | **Logs PAN-OS** : import en flux, agrégation, compteurs par règle, règles inutilisées | **avancée** (ex-phase 7, restreinte à PAN-OS) |
| 5 | Audit | ex-phase 4 ; bénéficie des données d'usage dès le premier pack |
| 6 | Constructeurs 2 à 5 (config **et** logs) | chaque sous-phase inclut l'import de logs du constructeur |
| 7 | Conversion | — |
| 8 | Durcissement | — |
| 9 | Mise à jour | — |
| 10 | Préparation release | — |
