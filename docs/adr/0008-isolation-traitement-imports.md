# ADR-0008 — Isolation du traitement des fichiers importés et protection des secrets

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
Les configurations et les logs importés sont des **données hostiles** (§6) : XXE, explosion
d'entités, expressions régulières catastrophiques (ReDoS) dans nos propres parseurs, archives
piégées, fichiers géants. Ils contiennent aussi des secrets (PSK, hash, communautés SNMP).

## Décision

### 1. Contrôles à l'entrée
- Taille maximale configurable, appliquée par nginx **et** par l'application, en flux.
- Types autorisés par détection du contenu (signature et premiers octets), pas par l'extension.
- Archives (ex. export Check Point en `.tar.gz`) : extraction en Python avec le filtre `data` de
  `tarfile` (bibliothèque standard), plus des contrôles propres au projet : nombre de fichiers,
  taille décompressée totale, taux de compression maximal, refus des liens, des chemins absolus et
  des `..`.
- XML : fabrique unique `safe_parser()` (lxml : `resolve_entities=False`, `no_network=True`,
  `huge_tree=False`, `load_dtd=False`, `dtd_validation=False`). Un test vérifie qu'aucun autre
  appel à lxml n'existe dans le code (règle d'architecture).
- Interdits : `eval`, `exec`, `pickle`, `marshal`, `yaml.load` non sûr, `shell=True` (règles ruff
  `S` et bandit, plus un test de recherche dans le code).

### 2. Sous-processus isolé
- Le worker lance chaque parsing dans un sous-processus Python dédié (`multiprocessing`, contexte
  `spawn`) avec `resource.setrlimit` : CPU, mémoire virtuelle, taille de fichier, nombre de
  descripteurs. Délai maximal imposé par le parent, qui tue le processus à expiration.
- Communication par JSON validé par Pydantic (le NIR), **jamais** par `pickle` d'objets fournis par
  le sous-processus.
- En mode Linux : unité systemd du worker avec `PrivateNetwork=yes`, `ProtectSystem=strict`,
  `NoNewPrivileges=yes`, `SystemCallFilter=@system-service`, `MemoryMax`. En mode Docker : conteneur
  worker **sans réseau** autre que l'accès à PostgreSQL, système de fichiers en lecture seule, toutes
  les capacités retirées.
- Les expressions régulières des parseurs sont **ancrées** et sans quantificateurs imbriqués ; un
  test par propriétés envoie des entrées aléatoires et pathologiques avec un délai maximal.

### 3. Secrets contenus dans les configurations
- Masquage par défaut à l'import : remplacés par un `SecretRef` (ADR-0004). Le fichier d'origine
  est conservé **chiffré** (AES-256-GCM, clé par fichier enveloppée par une clé maîtresse) ou
  supprimé, selon le paramétrage.
- Clé maîtresse : fichier hors base, droits `0400`, propriétaire le compte de service, chemin
  configurable (support d'un montage de secret Docker). Rotation documentée (réenveloppe des clés
  par fichier, sans rechiffrer les données).
- Le chiffrement du disque (LUKS) est recommandé dans le guide d'installation, mais n'est pas
  supposé.

## Conséquences
- (+) Une faille de parseur reste confinée : pas de réseau, ressources bornées, pas d'accès direct
  à la base depuis le sous-processus.
- (−) Coût de lancement d'un processus par import (négligeable devant la durée d'un parsing).
- `setrlimit` est propre à Linux : le développement sous un autre OS se fait en conteneur.

## Amendement phase 3 — mise en œuvre de l'isolation (proposé le 2026-12-19)
- **Lancement par `subprocess` plutôt que `multiprocessing`.** Le contexte `spawn` de
  `multiprocessing` transmet son amorçage et ses canaux par `pickle`, ce que le §2 interdit. Le
  worker lance donc `python -I -m fwaudit.imports.sandbox` :
  - sans shell, avec une commande fixe ;
  - avec un environnement réduit à `LANG` et le répertoire courant `/` ;
  - en échangeant du JSON seulement, sur l'entrée et la sortie standard.

  `-I` ignore les variables `PYTHON*` et retire le répertoire courant du chemin d'import.
- **Bornes appliquées par l'enfant** dès ses modules chargés, avant de lire le fichier :
  - `RLIMIT_CPU` = délai, `RLIMIT_AS` = `parse_memory_mb` ;
  - `RLIMIT_FSIZE` = 0 (aucune écriture de fichier) ;
  - `RLIMIT_NOFILE` = 16, `RLIMIT_NPROC` = 0, `RLIMIT_CORE` = 0.

  Le parent tue l'enfant au-delà de `parse_timeout_seconds`.
- **Clés.** L'enfant ne reçoit que la clé d'empreinte dérivée (HKDF, usage
  `secret-fingerprint`), jamais la clé maîtresse.
- **Revalidation.** Le parent revalide intégralement la réponse (NIR et rapport Pydantic). Une
  exception interne de l'enfant est rapportée sans détail, son message pouvant citer le fichier.
- **systemd.** L'unité du worker réautorise `setrlimit` et `prlimit64`, seuls appels du groupe
  `@resources` nécessaires pour **abaisser** ses limites. Les relever exige `CAP_SYS_RESOURCE`, qui
  reste retirée. `parse_memory_mb` vaut 2048 par défaut, sous `MemoryMax=4G`.
- **Original.** Il est conservé chiffré dans la base (`seal_blob`, contexte lié au SHA-256) et
  n'est jamais restitué par l'interface ni par l'API. L'option « supprimer l'original après
  analyse » du §3 reste à livrer.
- **Taille.** La taille maximale (`max_config_mb`) est vérifiée par l'application lors de la
  lecture par blocs. Starlette reçoit d'abord le fichier dans `/tmp` (tmpfs de 160 Mio en Docker),
  dans la limite de `client_max_body_size` de nginx.
