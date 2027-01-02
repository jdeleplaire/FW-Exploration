# Installer fwaudit sans internet

Ce guide installe le paquet `fwaudit-1.0.0.tar` sur un serveur Linux x86-64 isolé. Compter 20 minutes.

**Prérequis** : Docker 24 ou plus récent avec Compose 2.24 ou plus récent, `openssl` 3, `sudo`, 2 Go de disque plus vos
données, 5 Go de mémoire. Le disque doit être chiffré : adresses et règles importées sont en clair dans la base.

Si votre compte n'est pas dans le groupe `docker`, ajoutez `sudo` devant chaque commande `docker`.

## 1. Vérifier le paquet
Placez dans un même répertoire, puis ouvrez un terminal dans celui-ci :
- `fwaudit-1.0.0.tar`, `fwaudit-1.0.0.tar.sha256` et `fwaudit-1.0.0.tar.sig` ;
- `fwaudit-signature.pub`, la clé publique de l'éditeur, **reçue par un autre canal** que le paquet.

```bash
sha256sum --check fwaudit-1.0.0.tar.sha256
openssl dgst -sha256 -verify fwaudit-signature.pub -signature fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
```
Il faut lire `OK` puis `Verified OK`. Sinon, n'allez pas plus loin : le paquet est abîmé ou ne vient pas de l'éditeur.

## 2. Charger l'image
```bash
sudo mkdir -p /opt/fwaudit
sudo tar --no-same-owner -xf fwaudit-1.0.0.tar -C /opt/fwaudit
cd /opt/fwaudit
docker load -i fwaudit-1.0.0/image.tar
docker image inspect -f '{{.Id}}' fwaudit:1.0.0
cat fwaudit-1.0.0/IMAGE.txt
```
L'identifiant affiché doit être l'une des deux empreintes de `IMAGE.txt`.

## 3. Créer la clé maîtresse
Elle chiffre les fichiers importés et les sauvegardes. L'utilisateur 10001 est celui de l'application.

```bash
cd /opt/fwaudit
sudo cp fwaudit-1.0.0/compose.yaml compose.yaml
sudo install -d -m 0700 -o 10001 -g 10001 secrets sauvegardes
docker run --rm --network none -v /opt/fwaudit/secrets:/secrets fwaudit:1.0.0 generate-master-key /secrets/master.key
```
**Copiez `secrets/master.key` dans votre coffre-fort de mots de passe.** Sans elle, ni les fichiers importés ni les
sauvegardes ne sont lisibles, et personne ne peut la recréer.

## 4. Installer le certificat TLS
Remplacez `fwaudit.example.com` par le nom du serveur. Cette commande crée la clé privée et la demande de certificat :

```bash
cd /opt/fwaudit
sudo openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=fwaudit.example.com" -addext "subjectAltName=DNS:fwaudit.example.com" \
  -keyout secrets/tls.key -out secrets/tls.csr
```
Faites signer `secrets/tls.csr` par l'autorité de certification de votre entreprise, puis enregistrez le certificat
obtenu, suivi des certificats intermédiaires, dans `secrets/tls.crt` (format PEM).

Pour un simple essai, un certificat auto-signé suffit ; le navigateur affichera un avertissement :
```bash
sudo openssl req -x509 -key secrets/tls.key -in secrets/tls.csr -days 90 -copy_extensions copy -out secrets/tls.crt
```
Dans les deux cas, réservez les fichiers à l'application :
```bash
sudo chown 10001:10001 secrets/tls.key secrets/tls.crt
sudo chmod 0400 secrets/tls.key secrets/tls.crt
```

## 5. Démarrer
```bash
cd /opt/fwaudit
docker compose up -d --wait
docker compose ps
docker exec fwaudit-web-1 fwaudit --version
```
Les services `web` et `worker` doivent être démarrés.

## 6. Créer le premier administrateur
La commande demande deux fois le mot de passe ; rien ne s'affiche pendant la saisie.

<!-- essai: non -->
```bash
docker compose exec web fwaudit create-admin --username admin --display-name "Administrateur"
```
Ouvrez ensuite `https://127.0.0.1:8443` sur le serveur, connectez-vous et enregistrez le second facteur dans une
application d'authentification. Créez les autres comptes dans **Utilisateurs**, puis attribuez-les à chaque projet.

## 7. Ouvrir l'accès au réseau
Par défaut, l'application ne répond que sur le serveur lui-même. Pour la rendre accessible, créez `/opt/fwaudit/.env` :

```text
FWAUDIT_BIND=0.0.0.0
FWAUDIT_PORT=8443
```
puis relancez `docker compose up -d`. Limitez l'accès aux postes des auditeurs avec votre pare-feu. Attention : Docker
publie ses ports avant les règles de `ufw` et `firewalld` ; filtrez en amont, ou dans la chaîne `DOCKER-USER`.

Limites d'import, poids du score et durée des sessions se règlent dans `fwaudit.env` : voir `fwaudit-1.0.0/fwaudit.env.exemple`.

## 8. Programmer les sauvegardes
À faire avant toute utilisation réelle : voir [`sauvegarde.md`](sauvegarde.md).

## En mode rootless
Avec Podman, suivez plutôt [`podman.md`](podman.md), dont les commandes sont essayées à chaque version.

Avec Docker rootless, l'utilisateur 10001 du conteneur a un autre numéro sur l'hôte : le début de votre plage dans
`/etc/subuid`, plus 10000. Par exemple, `alice:100000:65536` donne 110000. Utilisez ce numéro à la place de 10001
dans les commandes `install` et `chown`.

## En cas de problème
| Symptôme | Cause probable |
|---|---|
| `droits trop ouverts sur la clé maîtresse` | `sudo chmod 0400 secrets/master.key` |
| `clé maîtresse illisible` ou erreur de certificat au démarrage | fichier de `secrets/` n'appartenant pas à 10001 |
| `web` s'arrête aussitôt | lire `docker compose logs web` |
| Un import reste en attente | lire `docker compose logs worker` |
| Archive Panorama refusée, `max_archive_kept_mb` cité | augmenter `FWAUDIT_MAX_ARCHIVE_KEPT_MB`, et la mémoire de `worker` |
| Archive refusée car trop grosse | augmenter `FWAUDIT_MAX_CONFIG_MB`, et la mémoire de `worker` si besoin |

## Désinstaller, ou repartir de zéro
**Irréversible** : ces commandes effacent projets, configurations, comptes, clé et sauvegardes locales. Copiez d'abord
ailleurs une sauvegarde et `master.key` si vous voulez pouvoir revenir en arrière.

<!-- essai: arrêt -->
```bash
cd /opt/fwaudit
docker compose down --volumes
docker image rm fwaudit:1.0.0
cd / && sudo rm -rf /opt/fwaudit
```
Reprenez ensuite à l'étape 1.

Une installation antérieure à la refonte (PostgreSQL et nginx) utilise le même nom de projet. Supprimez-la **avant**
d'installer celle-ci, depuis son propre répertoire, avec `docker compose down --volumes`. Ses données ne sont pas
reprises : les configurations sont à réimporter.
