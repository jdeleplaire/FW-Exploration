# Modèle de menaces (STRIDE) — fwaudit

- **Statut :** accepté (validé le 2026-12-19) (phase 0), à réviser à chaque phase qui ajoute une interface ou un flux
- **Date :** 2026-12-19
- **Référentiel de mesures :** OWASP ASVS 5.0 niveau 2 (les identifiants d'exigences seront reportés
  en phase 10 dans la checklist de test d'intrusion interne)

## 1. Actifs
| Actif | Sensibilité | Raison |
|-------|-------------|--------|
| Configurations importées et NIR | **Critique** | Cartographie complète du filtrage client : guide d'attaque. |
| Secrets contenus dans les configurations | **Critique** | PSK, hash, communautés SNMP. |
| Logs et agrégats | Élevée | Révèlent les flux internes et les adresses. |
| Plans de durcissement approuvés | Élevée | Un plan altéré poussé par un administrateur affaiblirait le firewall. |
| Comptes, secrets TOTP, sessions | Élevée | Accès à tout ce qui précède. |
| Journal d'audit applicatif | Élevée | Preuve et traçabilité. |
| Clé privée de signature des mises à jour | **Critique** | Hors application (ADR-0010), mais clé publique embarquée. |
| Clé maîtresse de chiffrement | **Critique** | Déchiffre les fichiers d'origine conservés. |

## 2. Diagramme de flux et frontières de confiance
```
 [Navigateur utilisateur] ──HTTPS──► ║ [nginx] ──► [web : FastAPI] ──► [PostgreSQL]
                                     ║                 │                    ▲
 [Administrateur sur l'hôte] ──CLI──►║ [fwaudit CLI] ───┤                    │
                                     ║                 ▼                    │
                                     ║          [table jobs] ◄── [worker] ──┘
                                     ║                              │ spawn, rlimits, sans réseau
                                     ║                              ▼
                                     ║                   [sous-processus de parsing] ◄── fichier hostile
                                     ║
 [Paquet .fwupd (support amovible)] ─►║ [module updates] ──► sauvegarde / application / retour arrière
```
Frontières : **F1** Internet/réseau utilisateur → nginx ; **F2** web → base ; **F3** worker →
sous-processus de parsing (le contenu importé est hostile) ; **F4** support amovible → module de
mise à jour ; **F5** hôte → conteneurs.

## 3. Menaces et mesures

| # | STRIDE | Menace | Mesures | Phase |
|---|--------|--------|---------|-------|
| T1 | S | Usurpation de compte par mot de passe deviné ou réutilisé | Argon2id, politique de mot de passe ANSSI, MFA TOTP obligatoire, verrouillage progressif, journalisation des échecs | 1 |
| T2 | S | Vol ou rejeu de session | Jeton opaque aléatoire, empreinte en base, cookies `Secure`/`HttpOnly`/`SameSite=Strict`, expiration d'inactivité et absolue, rotation à la connexion | 1 |
| T3 | S | CSRF sur une action d'approbation ou d'administration | Jeton CSRF synchronisé, `SameSite=Strict`, vérification de l'origine | 1 |
| T4 | T | Paquet de mise à jour altéré ou malveillant | Signature Ed25519, empreintes, extraction contrôlée, anti-régression (ADR-0005) | 9 |
| T5 | T | Altération d'un plan approuvé avant export | Plan figé à l'approbation (empreinte du contenu enregistrée dans le journal), export refusé si l'empreinte diffère | 8 |
| T6 | T | Altération du journal d'audit | Chaînage par hash, vérification périodique et à la demande, compte applicatif sans droit `UPDATE`/`DELETE` sur la table | 1 |
| T7 | T | Injection SQL | ORM et requêtes paramétrées, interdiction de `text()` par concaténation, bandit et CodeQL | 1 |
| T8 | R | Contestation d'une approbation ou d'un export | Journal d'audit (qui, quoi, quand, empreintes), principe des 4 yeux (l'auteur ne peut pas approuver) | 1, 8 |
| T9 | I | Accès à la configuration d'un autre périmètre (IDOR) | Contrôle d'autorisation côté serveur sur **chaque** accès, filtre de périmètre au niveau du dépôt de données, tests de permissions systématiques (matrice rôles × points d'accès) | 1 |
| T10 | I | Fuite de secrets contenus dans les configurations | Masquage à l'import, chiffrement des fichiers d'origine, secrets jamais journalisés ni exportés | 3 |
| T11 | I | XSS volant des données | Autoescape Jinja2, CSP sans `script-src` (aucun script exécutable) | 1 |
| T12 | I | XXE : lecture de fichiers locaux via un XML importé | Parseur durci unique, tests XXE | 3 |
| T13 | I | Fuite par un appel réseau sortant (télémétrie d'une dépendance, résolution de FQDN) | Aucun appel sortant (C5), test automatisé, worker sans réseau, revue des dépendances (ex. `opentelemetry-api` sans SDK) | 1 |
| T14 | I | Fuite de données réelles dans le dépôt de code | `.gitignore`, gitleaks, hook anti-données réelles (IPv4 et IPv6), fixtures synthétiques uniquement | 0 |
| T15 | D | Bombe d'archive, « billion laughs », fichier géant | Limites de taille, taux de compression, `huge_tree=False`, `rlimit`, délais | 3 |
| T16 | D | ReDoS dans un parseur du projet | Expressions ancrées, tests par propriétés avec délai, sous-processus tué à expiration | 3 |
| T17 | D | Saturation par l'import de logs (plus de 100 Go par jour) | Ingestion en flux, mémoire bornée, file de tâches avec quotas par périmètre, partitions purgeables | 4 |
| T18 | E | Exécution de code via un fichier importé | Pas d'`eval`/`pickle`/`yaml.load`, sous-processus isolé, conteneur sans capacités | 3 |
| T19 | E | Escalade horizontale ou verticale de rôle | RBAC côté serveur, rôle `admin` séparé, interdiction de s'attribuer un rôle, tests | 1 |
| T20 | E | Évasion du conteneur ou de l'hôte via la mise à jour | Pas de socket Docker dans les conteneurs, CLI hôte pour la mise à jour Docker | 9 |
| T21 | T | Compromission de la chaîne d'approvisionnement (dépendance, action CI) | Lockfile avec empreintes, actions épinglées par SHA, pip-audit et scan d'image bloquants, SBOM, minimum de dépendances | 0 |
| T22 | S, E | Dérive de configuration du durcissement : un plan généré affaiblit le filtrage | Diff obligatoire, justification par changement, vérification ensembliste que le plan ne fait que **restreindre** (sauf mention explicite), approbation à 4 yeux | 8 |
| T23 | T, E | Conversion qui ouvre en silence du trafic refusé à l'origine | Relecture de la configuration produite par le parseur cible, comparaison règle par règle, point bloquant sur toute ouverture possible, acquittement motivé et journalisé avant export (ADR-0020) | 6 |

## 4. Hypothèses et risques résiduels
- L'hôte et l'hyperviseur sont considérés comme de confiance ; un administrateur système malveillant
  n'est pas dans le périmètre.
- Le chiffrement du disque n'est pas supposé (recommandé dans le guide d'installation).
- Les événements individuels de logs ne sont pas conservés (ADR-0007), ce qui réduit l'exposition.
