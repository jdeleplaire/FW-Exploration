# ADR-0009 — Déploiement : distribution de référence, PostgreSQL embarqué, image de base et scan

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
Q3 : une distribution de référence et une archive autonome. Q12 : PostgreSQL fourni avec la
solution. C5 : installation hors ligne. C7 : zéro CVE connue, y compris les paquets OS de l'image.

## Décision

### 1. Mode Linux
- Distribution de référence : **Debian 13 (trixie)**, architecture x86_64.
- Livraison : archive autonome contenant le wheelhouse (application et dépendances, empreintes
  vérifiées), un interpréteur Python 3.15 autonome (Debian 13 fournit 3.13), les paquets
  **PostgreSQL 19** (dépôt PGDG, `.deb` inclus et vérifiés), la configuration nginx, les unités
  systemd durcies et un script d'installation idempotent.
- Comptes de service dédiés sans shell, répertoires `/opt/fwaudit` (code, en lecture seule),
  `/var/lib/fwaudit` (données), `/etc/fwaudit` (configuration, clé maîtresse).

### 2. Mode Docker
- Docker Compose : `nginx`, `web`, `worker`, `postgres`. Images exportées en `.tar` pour
  l'installation hors ligne.
- Image applicative multi-étapes : construction des wheels dans une étape, exécution dans une image
  **minimale** sans compilateur, sans gestionnaire de paquets si possible, utilisateur non root,
  système de fichiers en lecture seule, `cap_drop: [ALL]`, `no-new-privileges`.
- Image de base : à choisir en phase 1 sur **mesure de scan**, entre `python:3.15-slim-trixie`
  (Debian, connue mais souvent porteuse de CVE sans correctif disponible) et une base minimale
  reconstruite à partir de `debian:13-slim` en ne gardant que les bibliothèques nécessaires. Critère :
  zéro constat au scan au moment de la release.
- PostgreSQL : image officielle `postgres:19` (variante Debian), même exigence de scan.

### 3. Scan d'image (C7)
- Candidats : **Grype** (Anchore, Apache-2.0) et **Trivy** (Aqua, Apache-2.0). Choix en phase 1
  après vérification de l'historique de sécurité de la chaîne de distribution de chacun ; binaire
  téléchargé en version épinglée, empreinte et signature vérifiées, jamais via une action tierce non
  épinglée.
- La CI bloque au moindre constat. Exception : ADR avec CVE, justification (non atteignable,
  composant non utilisé), **date d'expiration**, et document VEX joint à la release.

### 4. Reverse proxy
nginx (paquet Debian ou image officielle), TLS 1.2 minimum avec suites conformes au guide ANSSI
TLS, limite de taille des requêtes, en-têtes de sécurité (complétés par l'application).

## Conséquences
- (+) Une seule cible Linux testée en CI (conteneur Debian 13), installation reproductible.
- (−) Embarquer un interpréteur Python autonome et PostgreSQL alourdit l'archive Linux (quelques
  centaines de Mo) ; c'est le prix du fonctionnement hors ligne avec des composants récents.
- RHEL 10 : à évaluer après la v1 si demandé.

## Amendement phase 1 (2026-12-19)
- **Scanner retenu : Grype 0.124.0** (binaire officiel épinglé, empreinte SHA-256 vérifiée dans le
  workflow `security.yml`, `--fail-on negligible`, liste d'exceptions vide dans
  `deploy/docker/grype.yaml`). Trivy est écarté pour cette phase afin de n'avoir qu'une chaîne
  d'outillage à surveiller.
- **Reste à faire :** vérification de la signature du binaire (cosign) en plus de l'empreinte.
- **Image de base provisoire :** `python:3.15-slim-trixie`. La décision définitive (ou bascule vers
  une base reconstruite) sera prise sur le premier résultat de scan en CI ; si des CVE Debian sans
  correctif bloquent, la bascule sera proposée plutôt qu'une exception.

## Amendement 2 — image minimale (validé le 2026-12-19)
Premier scan en CI de `python:3.15-slim-trixie` : 195 constats (2 Critical, 61 High), dont 125
marqués *won't fix* par Debian, pour l'essentiel dans des paquets inutiles à fwaudit (perl-base,
util-linux, sqlite, ncurses, tar, apt/dpkg, PAM).

**Décision :** l'image d'exécution part de `scratch` et ne reçoit que :
- l'interpréteur Python de l'image officielle, bibliothèque standard élaguée des modules sans usage
  (sqlite3, curses, readline, dbm, tkinter, uuid natif, ensurepip, tests) ;
- l'application installée dans `/opt/fwaudit` ;
- les seuls paquets Debian dont les bibliothèques sont effectivement chargées (calcul par `ldd`),
  plus `base-files` pour `/etc/os-release`.

Chaque paquet embarqué est enregistré dans `/var/lib/dpkg/status.d/` (méthode « distroless ») :
l'inventaire reste complet et les scanners voient tout ce qui est présent. Le script
`deploy/docker/build-rootfs.sh` vérifie dans un chroot le chargement de chaque bibliothèque et
l'import des modules critiques ; la CI vérifie le démarrage de la CLI et l'absence de shell.

**Constats résiduels attendus** (glibc, libgcc, OpenSSL, interpréteur Python 3.15.3) : mesurés au
scan suivant. Toute exception éventuelle fera l'objet d'un ADR dédié, CVE par CVE, avec
justification et date d'expiration, soumis à validation.
