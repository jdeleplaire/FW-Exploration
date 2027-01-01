# Mettre fwaudit à jour sans internet

Ce guide passe à la version 1.0.0 une installation faite dans `/opt/fwaudit`. Interruption : environ une minute. Les
données, la clé, le certificat et les réglages sont conservés.

## 1. Lire les changements et sauvegarder
Lisez `CHANGELOG.md` : il signale les ruptures et les configurations à réimporter. Puis sauvegardez :

```bash
cd /opt/fwaudit
docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker backup /sauvegardes
sudo cp compose.yaml compose.yaml.precedent
```

## 2. Vérifier le nouveau paquet
Comme à l'installation, avec la clé publique **déjà en votre possession**. Dans le répertoire qui contient le paquet :

```bash
cd "${PAQUET:-$HOME}"
sha256sum --check fwaudit-1.0.0.tar.sha256
openssl dgst -sha256 -verify fwaudit-signature.pub -signature fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
```
Il faut lire `OK` puis `Verified OK`.

## 3. Installer
La base est mise au nouveau schéma au démarrage.

```bash
sudo tar --no-same-owner -xf fwaudit-1.0.0.tar -C /opt/fwaudit
cd /opt/fwaudit
docker load -i fwaudit-1.0.0/image.tar
sudo cp fwaudit-1.0.0/compose.yaml compose.yaml
docker compose up -d --wait
```
Si vous aviez modifié `compose.yaml`, reportez vos changements. `.env` et `fwaudit.env` ne sont pas touchés.

## 4. Contrôler
```bash
docker exec fwaudit-web-1 fwaudit --version
docker exec fwaudit-web-1 fwaudit verify-audit-log
docker compose ps
```
Connectez-vous, ouvrez un projet, puis relancez une analyse : les contrôles ont pu évoluer.

<!-- essai: arrêt -->
Après quelques jours, supprimez l'ancienne image (`docker image ls fwaudit`, puis `docker image rm fwaudit:<ancienne>`)
et son répertoire.

## Revenir à la version précédente
Tout ce qui a été fait depuis la mise à jour disparaît : la base revient à la sauvegarde de l'étape 1, car une version
ne lit pas une base plus récente qu'elle.

```bash
cd /opt/fwaudit
docker compose down
sudo cp compose.yaml.precedent compose.yaml
SAUVEGARDE=$(sudo ls sauvegardes | grep fwbackup | tail -n 1)
docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker restore "/sauvegardes/$SAUVEGARDE"
docker compose up -d --wait
```
Vérifiez que `SAUVEGARDE` est bien celle de l'étape 1 si d'autres ont été faites depuis.
