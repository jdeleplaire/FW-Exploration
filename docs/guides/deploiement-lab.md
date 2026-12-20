# Guide — déploiement en lab

Ce guide installe fwaudit sur **une machine de lab** pour une recette : Docker Compose (recommandé)
ou services systemd. Il ne remplace pas un guide de production : pas de haute disponibilité, un
certificat autosigné, sauvegardes manuelles.

> **Confidentialité.** Le lab se recette avec les jeux **synthétiques** du dépôt
> (`tests/fixtures/synthetic/`). N'importez une configuration réelle que sur une machine dont le
> niveau de protection est validé pour ces données. Les secrets créés ci-dessous (clé maîtresse,
> mots de passe, clé TLS) ne doivent jamais être commités : `secrets/`, `*.key` et `*.crt` sont
> déjà exclus par `.gitignore`.

## 1. Prérequis

| Élément | Docker Compose | systemd |
|---|---|---|
| Système | Linux x86-64 récent | Debian 13 (trixie) ou équivalent |
| Logiciels | Docker Engine ≥ 24 avec le greffon `compose` | Python 3.15, PostgreSQL ≥ 16, nginx, uv 0.14 |
| Ressources | 2 vCPU, 8 Go de RAM, 20 Go de disque | idem |
| Réseau | port 443 entrant ; **aucun accès sortant nécessaire** à l'exécution | idem |

L'application ne fait aucun appel réseau sortant (C5). Seule la **construction** de l'image (ou de
l'environnement Python) a besoin d'un accès aux dépôts de paquets : construisez sur une machine
connectée, puis transférez (§ 2.2).

## 2. Docker Compose

Toutes les commandes partent de la racine du dépôt ; les fichiers propres au lab sont créés dans
`deploy/docker/` (chemins relatifs du `compose.yaml`).

### 2.1 Construire l'image
```bash
docker build -f deploy/docker/Dockerfile -t fwaudit:0.0.0 .
```
L'étiquette doit correspondre à `FWAUDIT_VERSION` (défaut `0.0.0`, version de `pyproject.toml`).

### 2.2 Transférer vers un lab sans Internet
Sur la machine connectée :
```bash
docker pull postgres:19
```
```bash
docker pull nginx:stable
```
```bash
docker save -o fwaudit-lab-images.tar fwaudit:0.0.0 postgres:19 nginx:stable
```
Copier l'archive et le dossier `deploy/` sur le lab, puis :
```bash
docker load -i fwaudit-lab-images.tar
```

### 2.3 Créer les secrets
Les conteneurs n'utilisent pas le même compte, donc les fichiers n'ont pas tous le même
propriétaire. Le contrôle de droits est strict : `fwaudit` refuse une clé maîtresse lisible par
d'autres comptes, et libpq ignore un fichier `pgpass` trop ouvert.

| Fichier | Lecteur | Propriétaire | Droits |
|---|---|---|---|
| `master.key` | web, worker, migrate (uid 10001) | `10001:10001` | `0400` |
| `pgpass` | web, worker, migrate (uid 10001) | `10001:10001` | `0400` |
| `pg_password` | PostgreSQL (uid 999 de l'image officielle) | `999:999` | `0400` |

```bash
mkdir -p deploy/docker/secrets && cd deploy/docker/secrets
```
```bash
head -c 32 /dev/urandom | base64 > master.key
```
```bash
openssl rand -base64 24 | tr -d '/+=' > pg_password
```
```bash
printf 'postgres:5432:fwaudit:fwaudit:%s\n' "$(cat pg_password)" > pgpass
```
```bash
sudo chown 10001:10001 master.key pgpass && sudo chown 999:999 pg_password && sudo chmod 0400 master.key pgpass pg_password
```
```bash
cd ../../..
```

**Conservez une copie hors ligne de `master.key`** : sans elle, les originaux chiffrés et les
secrets TOTP sont irrécupérables.

### 2.4 Certificat TLS du lab
Remplacez `fwaudit.lab.example` par le nom DNS (ou l'entrée `/etc/hosts`) utilisé pour joindre le
lab :
```bash
mkdir -p deploy/docker/tls
```
```bash
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes -keyout deploy/docker/tls/fwaudit.key -out deploy/docker/tls/fwaudit.crt -subj "/CN=fwaudit.lab.example" -addext "subjectAltName=DNS:fwaudit.lab.example"
```
```bash
chmod 0644 deploy/docker/tls/fwaudit.crt && chmod 0640 deploy/docker/tls/fwaudit.key
```
Si nginx ne peut pas lire la clé au démarrage (journal `Permission denied`), donnez-la au groupe
101 (`nginx` dans l'image officielle) : `sudo chgrp 101 deploy/docker/tls/fwaudit.key`.

### 2.5 Démarrer
```bash
docker compose -f deploy/docker/compose.yaml up -d
```
Ordre automatique :
1. PostgreSQL démarre et devient « healthy » ;
2. `migrate` applique le schéma, puis s'arrête avec le code 0 ;
3. `web`, `worker` et `nginx` démarrent.

Contrôle :
```bash
docker compose -f deploy/docker/compose.yaml ps -a
```
```bash
curl -k https://fwaudit.lab.example/api/v1/health
```
Réponse attendue : `{"status":"ok","version":"0.0.0"}`.

### 2.6 Premier administrateur
Commande interactive (mot de passe saisi deux fois, sans écho ; 12 caractères au moins) :
```bash
docker compose -f deploy/docker/compose.yaml run --rm -it web create-admin --username admin --display-name "Administrateur lab"
```

## 3. Variante systemd (sans Docker)

1. Compte de service et répertoires :
   ```bash
   sudo useradd --system --home /var/lib/fwaudit --shell /usr/sbin/nologin fwaudit
   ```
   ```bash
   sudo install -d -o fwaudit -g fwaudit -m 0700 /var/lib/fwaudit /etc/fwaudit
   ```
2. Environnement Python dans `/opt/fwaudit/venv`, avec les dépendances figées par `uv.lock` (même
   procédure que le `Dockerfile`, étape 1) :
   ```bash
   sudo uv venv /opt/fwaudit/venv --python 3.15
   ```
   ```bash
   uv export --locked --no-dev --no-emit-project --format requirements-txt -o /tmp/req.txt
   ```
   ```bash
   sudo uv pip install --python /opt/fwaudit/venv/bin/python --require-hashes -r /tmp/req.txt
   ```
   ```bash
   sudo uv pip install --python /opt/fwaudit/venv/bin/python --no-deps .
   ```
   Puis les packs de règles d'audit (lecture seule pour le compte de service) :
   ```bash
   sudo install -d -m 0755 /opt/fwaudit/rules && sudo cp -r rules/. /opt/fwaudit/rules/
   ```
3. PostgreSQL local, authentification `peer` par socket Unix (aucun mot de passe) :
   ```bash
   sudo -u postgres createuser fwaudit && sudo -u postgres createdb -O fwaudit fwaudit
   ```
4. Configuration et clé :
   ```bash
   sudo install -o fwaudit -g fwaudit -m 0600 deploy/fwaudit.toml.example /etc/fwaudit/fwaudit.toml
   ```
   ```bash
   sudo -u fwaudit /opt/fwaudit/venv/bin/fwaudit generate-master-key /etc/fwaudit/master.key
   ```
5. Schéma et administrateur :
   ```bash
   sudo -u fwaudit FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml /opt/fwaudit/venv/bin/fwaudit migrate
   ```
   ```bash
   sudo -u fwaudit FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml /opt/fwaudit/venv/bin/fwaudit create-admin --username admin --display-name "Administrateur lab"
   ```
6. Services et reverse proxy. Les deux unités sont durcies (pas de réseau IP pour le worker,
   système de fichiers en lecture seule). Dans `deploy/nginx/fwaudit.nginx`, remplacez
   `http://web:8000` par `http://127.0.0.1:8000` et placez le certificat du § 2.4 sous
   `/etc/nginx/tls/`.
   ```bash
   sudo cp deploy/systemd/fwaudit-*.service /etc/systemd/system/ && sudo systemctl daemon-reload
   ```
   ```bash
   sudo systemctl enable --now fwaudit-web fwaudit-worker
   ```

## 4. Recette fonctionnelle

1. **Connexion.** Ouvrez `https://fwaudit.lab.example/` et acceptez le certificat autosigné.
   Connectez-vous avec `admin`, puis enrôlez le second facteur : saisissez la clé affichée dans une
   application TOTP et confirmez avec le code.
2. **Périmètre.** Dans *Périmètres*, créez un client (ex. « Client lab »).
3. **Utilisateur métier.** Le rôle `admin` ne donne accès à **aucune** donnée métier (séparation
   des rôles). Dans *Utilisateurs*, créez `auditeur` avec un mot de passe temporaire, puis
   attribuez-lui le rôle `auditeur` sur « Client lab ».
4. **Import.** Déconnectez-vous et connectez-vous en `auditeur` : changement de mot de passe
   imposé, puis enrôlement TOTP. Dans *Imports*, déposez
   `tests/fixtures/synthetic/parsers/paloalto/multi_vsys.xml`.
5. **Résultat.** La fiche passe de « en attente » à « analysé » après quelques secondes (bouton
   *Actualiser*). Vérifiez :
   - la synthèse (équipements, contextes, règles) ;
   - le rapport d'analyse ;
   - le téléchargement du NIR (JSON) et de la configuration régénérée.
6. **Audit.** Déposez `tests/fixtures/synthetic/audit/audit_cases.xml`, conçue pour déclencher
   les règles des packs livrés. Une fois l'import analysé, la section *Audits* de la fiche propose
   les packs `anssi` et `paloalto` : laissez-les cochés, puis cliquez sur *Lancer l'audit*.
   La page de l'audit doit afficher :
   - 20 constats : 1 critique, 6 élevés, 7 moyens, 6 faibles ;
   - les avertissements : couverture (AAA et syslog non analysés pour PAN-OS) et références à
     vérifier.

   Téléchargez ensuite les rapports HTML, PDF, CSV et JSON. Le rapport HTML s'ouvre hors ligne,
   sans aucune requête externe.
7. **Refus attendus.** Déposez un fichier texte quelconque : refus immédiat, « format de
   configuration non reconnu ». Avec `single_vsys.xml`, le rapport doit lister des points
   BLOQUANTS (règle incomplète, action inconnue).
8. **Journal.** En `admin`, *Journal d'audit* montre :
   - les connexions ;
   - les événements `config.import.requested` et `config.import.succeeded` ;
   - les événements `audit.run.requested`, `audit.run.succeeded` et `audit.report.exported` ;
   - les exports.

   *Vérifier l'intégrité de la chaîne* doit conclure « Chaîne intègre ».

## 5. Exploitation courante

Dans cette section, `dc` désigne `docker compose -f deploy/docker/compose.yaml`.

| Action | Docker Compose | systemd |
|---|---|---|
| Journaux | `dc logs -f web worker` | `journalctl -u fwaudit-web -u fwaudit-worker -f` |
| Intégrité du journal d'audit | `dc run --rm web verify-audit-log` | `sudo -u fwaudit … fwaudit verify-audit-log` |
| Sauvegarde de la base | `dc exec postgres pg_dump -U fwaudit -Fc fwaudit > fwaudit.dump` | `sudo -u fwaudit pg_dump -Fc fwaudit > fwaudit.dump` |
| Arrêt | `dc down` | `systemctl stop fwaudit-web fwaudit-worker` |
| Remise à zéro complète | `dc down -v` (**efface** la base et les données) | `dropdb fwaudit` puis § 3.3 |

Sauvegardez la base **et** `master.key` ensemble : l'une est inutilisable sans l'autre.

## 6. Dépannage

| Symptôme | Cause probable | Correction |
|---|---|---|
| `migrate` termine en erreur « clé maîtresse illisible » ou « droits trop ouverts » | propriétaire ou droits de `master.key` | § 2.3 : `10001:10001`, `0400` |
| `migrate` termine en erreur d'authentification PostgreSQL | `pgpass` ignoré (droits) ou mot de passe différent de `pg_password` | § 2.3 ; si la base a déjà été initialisée avec un autre mot de passe : `dc down -v` puis relancer |
| nginx ne démarre pas : « error mounting … fwaudit.conf … not a directory » | copie antérieure à la correction : `fwaudit.conf` (ignoré par `.gitignore`) manquait, Docker a créé un répertoire vide appartenant à root | `sudo rmdir deploy/nginx/fwaudit.conf`, récupérer `deploy/nginx/fwaudit.nginx`, puis `dc down` et `dc up -d` |
| « Origine refusée. » (403) à chaque connexion depuis un navigateur, même sur le port 443 | image antérieure au correctif : `Referrer-Policy: no-referrer` faisait envoyer `Origin: null` par le navigateur | reconstruire l'image depuis `main` à jour (§ 2.1, `docker build …`), puis `dc up -d --force-recreate` |
| « Origine refusée. » (403) à la connexion, lab sur un autre port | lab publié sur un autre port que 443 (ex. `8443:443`) : l'en-tête `Origin` contient le port, pas `Host` | publier sur 443, ou remplacer `$host` par `$http_host` dans `deploy/nginx/fwaudit.nginx` |
| Import refusé : « Fichier trop volumineux » | `max_config_mb` (64 Mio par défaut) | `FWAUDIT_MAX_CONFIG_MB` dans `compose.yaml`, en restant sous le tmpfs `/tmp` (160 Mio) et sous `client_max_body_size` de nginx |
| Import « refusé » avec « délai … dépassé » ou « ressources dépassées » | fichier très volumineux ou pathologique | `FWAUDIT_PARSE_TIMEOUT_SECONDS`, `FWAUDIT_PARSE_MEMORY_MB` (sous `MemoryMax` en systemd) |
| Import bloqué « en attente » | worker arrêté | `dc ps -a`, `dc logs worker` |
| Worker en échec à chaque import (systemd), processus tué par `SIGSYS` | unité ancienne sans `SystemCallFilter=setrlimit prlimit64` | recopier `deploy/systemd/fwaudit-worker.service`, `systemctl daemon-reload` |

## 7. Limites du lab
- Certificat autosigné et mot de passe PostgreSQL généré localement : à remplacer par l'IGC et la
  gestion de secrets de l'organisation avant toute mise en production.
- Un seul worker ; pour paralléliser l'analyse des imports, ajoutez des instances
  (`dc up -d --scale worker=2`). La file de tâches le permet (ADR-0007).
- Le chiffrement du disque (LUKS) est recommandé mais non configuré ici (ADR-0008).
- Les mises à jour hors ligne signées (ADR-0005) arrivent dans une phase ultérieure : en lab, une
  mise à jour consiste à reconstruire l'image puis à relancer `dc up -d`, qui réapplique les
  migrations.
