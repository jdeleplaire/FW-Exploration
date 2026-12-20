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
| Sauvegarde de la base | `dc exec -T postgres pg_dump -U fwaudit -Fc fwaudit > fwaudit.dump` | `sudo -u fwaudit pg_dump -Fc fwaudit > fwaudit.dump` |
| Arrêt | `dc down` | `systemctl stop fwaudit-web fwaudit-worker` |
| Remise à zéro complète | § 7.1 (`dc down -v` **efface** la base et les données) | § 7.2 |

Sauvegardez la base **et** `master.key` ensemble : l'une est inutilisable sans l'autre.

## 6. Mise à jour (upgrade)

Cette procédure installe une version plus récente de fwaudit (`main` à jour) sur un lab déjà
déployé. Elle conserve la base, les imports et les secrets.

La version déclarée dans `pyproject.toml` reste `0.0.0` tant qu'aucune version n'est publiée : la
sonde `/api/v1/health` ne permet donc pas de distinguer deux builds. Les images sont repérées par
le **commit** dont elles sont issues (étiquette `0.0.0-<commit>`).

### 6.1 Avant de commencer
1. **Lisez le `CHANGELOG.md`** entre la version installée et la nouvelle. Repérez en particulier :
   - les migrations de schéma : le retour arrière (§ 6.4) passe alors par la restauration de la
     base ;
   - les changements dans `deploy/` (compose, nginx, unités systemd) ou dans la configuration ;
   - les actions manuelles signalées.
2. **Prévoyez une coupure** de quelques minutes : les services sont recréés et les migrations
   s'appliquent avant le redémarrage de l'interface.
3. **Préparez un répertoire de sauvegarde hors du dépôt** : une sauvegarde contient des données
   d'imports, qui ne doivent jamais se retrouver dans le clone Git.
   ```bash
   mkdir -p ~/fwaudit-sauvegardes && chmod 0700 ~/fwaudit-sauvegardes
   ```

### 6.2 Docker Compose
Rappel : `dc` désigne `docker compose -f deploy/docker/compose.yaml`.

**Sur la machine connectée :** récupérez la nouvelle version, puis construisez une image étiquetée
par commit. L'image précédente reste disponible pour le retour arrière.
```bash
git checkout main && git pull --ff-only origin main
```
```bash
TAG="0.0.0-$(git rev-parse --short HEAD)" && echo "$TAG"
```
```bash
docker build -f deploy/docker/Dockerfile -t "fwaudit:$TAG" .
```
Préparez le transfert : l'image, et le dossier `deploy/` **sans** les secrets, les certificats ni
le fichier `.env` du lab.
```bash
docker save -o "fwaudit-$TAG.tar" "fwaudit:$TAG"
```
```bash
tar -czf "fwaudit-deploy-$TAG.tgz" --exclude=deploy/docker/secrets --exclude=deploy/docker/tls --exclude=deploy/docker/.env deploy
```
Pensez aussi à rafraîchir régulièrement les images tierces (correctifs de sécurité) : `docker pull`
puis `docker save` de `postgres:19` et `nginx:stable`, comme au § 2.2. **Ne changez pas la version
majeure de PostgreSQL** (`postgres:19` → `postgres:20`) par cette procédure : un changement de
version majeure exige un export puis une restauration de la base.

**Sur le lab**, depuis la racine du dépôt, définissez la même étiquette (elle figure dans le nom
des archives) :
```bash
TAG=0.0.0-abc1234
```
1. **Notez l'étiquette en service**, qui servira au retour arrière : `fwaudit:0.0.0` après
   l'installation initiale, ou la valeur de `deploy/docker/.env` après une première mise à jour.
   ```bash
   dc config --images
   ```
2. **Sauvegardez la base**. L'option `-T` est indispensable : sans elle, le pseudo-terminal
   corrompt le fichier binaire.
   ```bash
   dc exec -T postgres pg_dump -U fwaudit -Fc fwaudit > ~/fwaudit-sauvegardes/avant-$TAG.dump
   ```
   Vérifiez que vous disposez toujours d'une copie hors ligne de `deploy/docker/secrets/master.key`
   (§ 2.3). La mise à jour ne touche pas au volume `appdata` (originaux chiffrés). Pour une
   sauvegarde complète du lab, vous pouvez l'archiver aussi :
   ```bash
   docker run --rm -v fwaudit_appdata:/data:ro -v ~/fwaudit-sauvegardes:/sauvegarde postgres:19 tar -czf /sauvegarde/appdata-avant-$TAG.tgz -C /data .
   ```
3. **Chargez l'image et les fichiers de déploiement.** L'extraction remplace les fichiers suivis
   par Git et laisse `secrets/`, `tls/` et `.env` intacts. Si le lab est un clone Git avec accès au
   dépôt, un `git pull --ff-only` remplace cette extraction.
   ```bash
   docker load -i fwaudit-$TAG.tar
   ```
   ```bash
   tar -xzf fwaudit-deploy-$TAG.tgz
   ```
4. **Basculez.** Compose lit `FWAUDIT_VERSION` dans `deploy/docker/.env` (fichier propre au lab,
   ignoré par Git). Vérifiez l'image retenue, puis recréez les conteneurs. `migrate` s'exécute de
   nouveau et applique les migrations avant le redémarrage de `web` et `worker`.
   ```bash
   echo "FWAUDIT_VERSION=$TAG" > deploy/docker/.env
   ```
   ```bash
   dc config --images
   ```
   ```bash
   dc up -d --force-recreate
   ```
5. **Contrôlez** (§ 6.3).

Une fois la nouvelle version validée, supprimez les images de plus d'une version d'écart avec
`docker image rm fwaudit:<étiquette>`. **Gardez la précédente** pour un retour arrière.

### 6.3 Contrôles après mise à jour
1. `migrate` s'est terminé avec le code 0, et les autres services sont `running` (`healthy` pour
   `web`) :
   ```bash
   dc ps -a
   ```
   ```bash
   dc logs migrate
   ```
   Le journal de `migrate` se termine par « Schéma à jour. ».
2. Sonde de santé :
   ```bash
   curl -k https://fwaudit.lab.example/api/v1/health
   ```
3. Intégrité du journal d'audit, qui doit conclure que la chaîne est intègre :
   ```bash
   dc run --rm web verify-audit-log
   ```
4. Recette courte, dans le navigateur :
   - connexion avec MFA ;
   - ouverture d'un import existant (l'ancien contenu reste lisible) ;
   - import d'une fixture synthétique, par exemple
     `tests/fixtures/synthetic/parsers/panorama/panorama.xml` pour les imports Panorama, puis audit
     (§ 4, étapes 4 à 6).

   Rechargez la page avec Ctrl+F5 si l'interface semble inchangée (cache du navigateur).

En cas d'échec, consultez d'abord `dc logs migrate web worker`, puis le § 8. Si le problème ne se
corrige pas rapidement, revenez à la version précédente (§ 6.4).

### 6.4 Retour arrière
**Sans migration de schéma** dans la nouvelle version (d'après le CHANGELOG), il suffit de remettre
l'étiquette précédente :
```bash
echo "FWAUDIT_VERSION=0.0.0" > deploy/docker/.env
```
Remplacez `0.0.0` par l'étiquette notée à l'étape 1 du § 6.2, puis recréez les conteneurs :
```bash
dc up -d --force-recreate
```

**Avec migration de schéma**, l'ancienne image ne connaît pas le nouveau schéma : restaurez d'abord
la base sauvegardée. Les données créées depuis la sauvegarde sont perdues.
1. Arrêtez les services applicatifs ; PostgreSQL reste démarré :
   ```bash
   dc stop nginx web worker
   ```
2. Restaurez la sauvegarde :
   ```bash
   dc exec -T postgres pg_restore -U fwaudit -d fwaudit --clean --if-exists < ~/fwaudit-sauvegardes/avant-$TAG.dump
   ```
3. Remettez l'étiquette précédente dans `deploy/docker/.env`, puis recréez les conteneurs :
   ```bash
   dc up -d --force-recreate
   ```

Si la mise à jour avait aussi modifié des fichiers de `deploy/`, restaurez leur version précédente
(archive ou `git checkout <commit précédent> -- deploy`) avant de recréer les conteneurs.

### 6.5 Variante systemd
Les unités lancent `/opt/fwaudit/venv/bin/fwaudit` et lisent les règles dans `/opt/fwaudit/rules`.
Pour basculer d'un coup et pouvoir revenir en arrière, chaque version est installée dans son propre
répertoire, puis `venv` et `rules` deviennent des **liens symboliques** vers la version active. Un
environnement Python ne se déplace pas sans précaution : seuls les liens changent, jamais les
répertoires versionnés.

Comme au § 3, la construction de l'environnement a besoin d'accéder à l'index de paquets. Toutes
les commandes partent de la racine du dépôt à jour (`git pull --ff-only origin main`).

1. **Définissez l'étiquette et sauvegardez** la base et la configuration :
   ```bash
   TAG="0.0.0-$(git rev-parse --short HEAD)" && echo "$TAG"
   ```
   ```bash
   sudo -u fwaudit pg_dump -Fc fwaudit > ~/fwaudit-sauvegardes/avant-$TAG.dump
   ```
   ```bash
   sudo tar -czf ~/fwaudit-sauvegardes/etc-fwaudit-avant-$TAG.tgz -C /etc fwaudit
   ```
2. **Installez la nouvelle version à côté de l'ancienne**, sans arrêter les services :
   ```bash
   sudo uv venv /opt/fwaudit/venv-$TAG --python 3.15
   ```
   ```bash
   uv export --locked --no-dev --no-emit-project --format requirements-txt -o /tmp/req.txt
   ```
   ```bash
   sudo uv pip install --python /opt/fwaudit/venv-$TAG/bin/python --require-hashes -r /tmp/req.txt
   ```
   ```bash
   sudo uv pip install --python /opt/fwaudit/venv-$TAG/bin/python --no-deps .
   ```
   ```bash
   sudo install -d -m 0755 /opt/fwaudit/rules-$TAG && sudo cp -r rules/. /opt/fwaudit/rules-$TAG/
   ```
3. **Première mise à jour uniquement** : l'installation du § 3 a créé `venv` et `rules` comme de
   vrais répertoires. Arrêtez les services, puis renommez-les en version « initiale » :
   ```bash
   sudo systemctl stop fwaudit-web fwaudit-worker
   ```
   ```bash
   sudo mv /opt/fwaudit/venv /opt/fwaudit/venv-initial && sudo mv /opt/fwaudit/rules /opt/fwaudit/rules-initial
   ```
4. **Basculez, migrez, redémarrez** :
   ```bash
   sudo systemctl stop fwaudit-web fwaudit-worker
   ```
   ```bash
   sudo ln -sfn venv-$TAG /opt/fwaudit/venv && sudo ln -sfn rules-$TAG /opt/fwaudit/rules
   ```
   ```bash
   sudo -u fwaudit FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml /opt/fwaudit/venv/bin/fwaudit migrate
   ```
   Si le CHANGELOG signale une modification des unités, recopiez-les avant le redémarrage
   (`sudo cp deploy/systemd/fwaudit-*.service /etc/systemd/system/ && sudo systemctl daemon-reload`).
   Pour une modification de `deploy/nginx/fwaudit.nginx`, reportez-la dans la configuration nginx
   (§ 3, étape 6) puis lancez `sudo systemctl reload nginx`.
   ```bash
   sudo systemctl start fwaudit-web fwaudit-worker
   ```
5. **Contrôlez** comme au § 6.3, avec `journalctl -u fwaudit-web -u fwaudit-worker` pour les
   journaux et `sudo -u fwaudit FWAUDIT_CONFIG=/etc/fwaudit/fwaudit.toml /opt/fwaudit/venv/bin/fwaudit verify-audit-log`
   pour le journal d'audit.
6. **Retour arrière** :
   - arrêtez les services ;
   - si la version comportait une migration, restaurez la base :
     `sudo -u fwaudit pg_restore --clean --if-exists -d fwaudit < ~/fwaudit-sauvegardes/avant-$TAG.dump` ;
   - repointez les liens vers la version précédente (`venv-initial` et `rules-initial`, ou
     l'étiquette précédente) avec `sudo ln -sfn` ;
   - redémarrez les services.

   Une fois la nouvelle version validée, vous pouvez supprimer les répertoires `venv-*` et
   `rules-*` de plus d'une version d'écart.

## 7. Désinstallation et remise à zéro

Cette section supprime une installation existante pour repartir d'un lab vierge. Elle s'applique
aussi quand un essai précédent a laissé une base initialisée avec d'autres secrets : par exemple
`migrate` en échec sur « password authentication failed for user "fwaudit" ».

> **Irréversible.** La base, les imports, les rapports et le journal d'audit sont effacés. Si des
> données doivent être conservées, sauvegardez-les d'abord (§ 6.2, étape 2). Une sauvegarde de la
> base est **illisible sans la `master.key` correspondante** : conservez les deux ensemble, ou
> détruisez les deux.

### 7.1 Docker Compose
Toutes les commandes partent de la racine du dépôt ; `dc` désigne
`docker compose -f deploy/docker/compose.yaml`.

1. **Supprimez les conteneurs, les réseaux et les volumes** (`pgdata` pour la base, `appdata` pour
   les originaux chiffrés). L'option `-v` est indispensable : sans elle, l'ancienne base est
   conservée avec son ancien mot de passe.
   ```bash
   dc down -v --remove-orphans
   ```
2. **Vérifiez qu'il ne reste rien.** Les deux commandes ne doivent rien afficher :
   ```bash
   docker ps -a --filter label=com.docker.compose.project=fwaudit --format '{{.Names}}'
   ```
   ```bash
   docker volume ls --filter label=com.docker.compose.project=fwaudit --format '{{.Name}}'
   ```
   S'il reste des éléments (fichier `compose.yaml` absent ou modifié depuis l'installation),
   supprimez-les directement :
   ```bash
   docker ps -aq --filter label=com.docker.compose.project=fwaudit | xargs -r docker rm -f
   ```
   ```bash
   docker volume ls -q --filter label=com.docker.compose.project=fwaudit | xargs -r docker volume rm
   ```
   ```bash
   docker network ls -q --filter label=com.docker.compose.project=fwaudit | xargs -r docker network rm
   ```
3. **Supprimez les secrets, le certificat et le fichier `.env`** propres au lab. Ils appartiennent
   à d'autres comptes (§ 2.3), d'où `sudo`.
   ```bash
   sudo rm -rf deploy/docker/secrets deploy/docker/tls deploy/docker/.env
   ```
   Si un ancien essai a laissé un répertoire `deploy/nginx/fwaudit.conf` (§ 8), supprimez-le aussi :
   `sudo rmdir deploy/nginx/fwaudit.conf`.
4. **Supprimez les images fwaudit** (facultatif, mais recommandé pour être certain de reconstruire
   depuis `main` à jour). Listez-les, puis supprimez chaque étiquette affichée :
   ```bash
   docker image ls fwaudit
   ```
   ```bash
   docker image rm fwaudit:0.0.0
   ```
   Les images `postgres:19` et `nginx:stable` ne contiennent aucune donnée du lab : vous pouvez les
   garder.
5. **Contrôlez le dépôt.** Mettez-le à jour, puis listez les fichiers ignorés par Git : il ne doit
   rester que des fichiers de développement (`.venv/`, caches). Une archive ou une sauvegarde
   oubliée (`*.tar`, `*.tgz`, `*.dump`) se supprime à la main.
   ```bash
   git checkout main && git pull --ff-only origin main
   ```
   ```bash
   git status --short --ignored
   ```
   Le plus simple reste souvent de supprimer le répertoire du dépôt et de le cloner à nouveau.
6. **Réinstallez** depuis le § 2.1 : construction de l'image, **nouveaux** secrets (§ 2.3),
   certificat (§ 2.4), démarrage (§ 2.5), puis premier administrateur (§ 2.6).

### 7.2 Variante systemd
1. Arrêtez et retirez les services :
   ```bash
   sudo systemctl disable --now fwaudit-web fwaudit-worker
   ```
   ```bash
   sudo rm -f /etc/systemd/system/fwaudit-web.service /etc/systemd/system/fwaudit-worker.service && sudo systemctl daemon-reload
   ```
2. Supprimez la base et le rôle PostgreSQL :
   ```bash
   sudo -u postgres dropdb --if-exists fwaudit
   ```
   ```bash
   sudo -u postgres dropuser --if-exists fwaudit
   ```
3. Supprimez le code, la configuration (dont `master.key`) et les données :
   ```bash
   sudo rm -rf /opt/fwaudit /etc/fwaudit /var/lib/fwaudit
   ```
4. Retirez la configuration nginx du lab : le fichier de site installé au § 3, étape 6 (par
   exemple `/etc/nginx/conf.d/fwaudit.conf`) et le certificat placé sous `/etc/nginx/tls/`. Puis
   vérifiez et rechargez nginx :
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```
5. Supprimez le compte de service :
   ```bash
   sudo userdel fwaudit
   ```
6. Réinstallez depuis le § 3, étape 1.

### 7.3 Sauvegardes
Les sauvegardes de `~/fwaudit-sauvegardes/` (§ 6) ne sont pas supprimées par les étapes
précédentes. Supprimez-les si elles ne servent plus, avec la copie hors ligne de la `master.key`
correspondante :
```bash
rm -rf ~/fwaudit-sauvegardes
```
Sur un disque SSD ou un système de fichiers journalisé, une suppression ne garantit pas
l'effacement physique des données. Si le lab a reçu des données réelles, le chiffrement du disque
(ADR-0008) et la procédure d'effacement de l'organisation s'appliquent.

## 8. Dépannage

| Symptôme | Cause probable | Correction |
|---|---|---|
| `migrate` termine en erreur « clé maîtresse illisible » ou « droits trop ouverts » | propriétaire ou droits de `master.key` | § 2.3 : `10001:10001`, `0400` |
| `migrate` termine en erreur d'authentification PostgreSQL | `pgpass` ignoré (droits) ou mot de passe différent de `pg_password` | § 2.3 ; si la base a déjà été initialisée avec un autre mot de passe : remise à zéro (§ 7.1) |
| nginx ne démarre pas : « error mounting … fwaudit.conf … not a directory » | copie antérieure à la correction : `fwaudit.conf` (ignoré par `.gitignore`) manquait, Docker a créé un répertoire vide appartenant à root | `sudo rmdir deploy/nginx/fwaudit.conf`, récupérer `deploy/nginx/fwaudit.nginx`, puis `dc down` et `dc up -d` |
| « Origine refusée. » (403) à chaque connexion depuis un navigateur, même sur le port 443 | image antérieure au correctif : `Referrer-Policy: no-referrer` faisait envoyer `Origin: null` par le navigateur | reconstruire l'image depuis `main` à jour (§ 2.1, `docker build …`), puis `dc up -d --force-recreate` |
| « Origine refusée. » (403) à la connexion, lab sur un autre port | lab publié sur un autre port que 443 (ex. `8443:443`) : l'en-tête `Origin` contient le port, pas `Host` | publier sur 443, ou remplacer `$host` par `$http_host` dans `deploy/nginx/fwaudit.nginx` |
| Import refusé : « Fichier trop volumineux » | `max_config_mb` (64 Mio par défaut) | `FWAUDIT_MAX_CONFIG_MB` dans `compose.yaml`, en restant sous le tmpfs `/tmp` (160 Mio) et sous `client_max_body_size` de nginx |
| Import « refusé » avec « délai … dépassé » ou « ressources dépassées » | fichier très volumineux ou pathologique | `FWAUDIT_PARSE_TIMEOUT_SECONDS`, `FWAUDIT_PARSE_MEMORY_MB` (sous `MemoryMax` en systemd) |
| Import bloqué « en attente » | worker arrêté | `dc ps -a`, `dc logs worker` |
| Worker en échec à chaque import (systemd), processus tué par `SIGSYS` | unité ancienne sans `SystemCallFilter=setrlimit prlimit64` | recopier `deploy/systemd/fwaudit-worker.service`, `systemctl daemon-reload` |

## 9. Limites du lab
- Certificat autosigné et mot de passe PostgreSQL généré localement : à remplacer par l'IGC et la
  gestion de secrets de l'organisation avant toute mise en production.
- Un seul worker ; pour paralléliser l'analyse des imports, ajoutez des instances
  (`dc up -d --scale worker=2`). La file de tâches le permet (ADR-0007).
- Le chiffrement du disque (LUKS) est recommandé mais non configuré ici (ADR-0008).
- Les mises à jour hors ligne signées (ADR-0005) arrivent dans une phase ultérieure ; en
  attendant, la mise à jour est manuelle (§ 6).
