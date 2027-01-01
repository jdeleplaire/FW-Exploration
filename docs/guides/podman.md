# fwaudit avec Podman, sans privilège (rootless)

Variante de [`installation.md`](installation.md) pour un serveur sans Docker : aucun démon, et aucun droit root pour
l'application. Les conteneurs appartiennent à un compte dédié et sont démarrés par systemd (Quadlet). Ce sont la même
image, les mêmes données et le même durcissement.

**Prérequis** : Linux x86-64 avec systemd et cgroups v2, Podman 4.6 ou plus récent (RHEL 9, Ubuntu 24.04, Debian 13),
`openssl` 3, `sudo`, 2 Go de disque plus vos données, 5 Go de mémoire. Le disque doit être chiffré.

Vérifiez d'abord la signature du paquet : étape 1 de [`installation.md`](installation.md).

## Déploiement automatique
Un script fait les étapes 1 et 2 ci-dessous, sans internet, et les mises à jour. **Après avoir vérifié la signature**, car
le script vient du paquet, lancez avec votre compte d'administration :

<!-- essai: non -->
```bash
tar -xf fwaudit-1.0.0.tar fwaudit-1.0.0/podman/deployer.sh
sudo bash fwaudit-1.0.0/podman/deployer.sh fwaudit-1.0.0.tar --cle-publique fwaudit-signature.pub \
  --nom fwaudit.example.com --admin admin
```
`fwaudit-1.0.0.tar.sig` doit être à côté du paquet. Le mot de passe de l'administrateur est demandé au clavier. À la fin, le
script rappelle de **copier la clé maîtresse dans votre coffre-fort** ; il ne l'affiche jamais lui-même.

| Besoin | Option |
|---|---|
| Contrôler le serveur et le paquet, sans rien modifier | `--verifier` |
| Installer le certificat signé par votre autorité | `--certificat FICHIER`, et `--cle-tls FICHIER` si la clé vient d'ailleurs |
| Ouvrir au réseau | `--ecoute 0.0.0.0`, et `--port PORT` |
| Essayer un paquet non signé | `--sans-signature` au lieu de `--cle-publique` |

Relancer le script est sans danger : clé, certificat, réglages et données sont conservés, et une sauvegarde est faite avant
toute modification. Pour **mettre à jour**, lancez celui du nouveau paquet, sans `--admin`. En cas d'échec, il s'arrête et
montre les logs, sans revenir seul à l'ancienne version : voir l'étape 6. Il ne touche pas au pare-feu de l'hôte et ne
désinstalle rien.

## 1. Créer le compte dédié
Avec votre compte d'administration, dans le répertoire qui contient le paquet :

```bash
sudo useradd --create-home --shell /bin/bash fwaudit
sudo loginctl enable-linger fwaudit
grep fwaudit /etc/subuid
sudo install -o fwaudit -g fwaudit -m 0600 fwaudit-1.0.0.tar /home/fwaudit/
```
`grep` doit afficher une ligne : c'est la plage d'identifiants du compte. `enable-linger` fait démarrer l'application avec
le serveur, sans que personne n'ouvre de session.

## 2. Installer
**Toutes les commandes qui suivent se lancent avec le compte `fwaudit`.** Pour l'ouvrir :

<!-- essai: non -->
```bash
sudo -iu fwaudit
```
Chargez l'image et créez la clé maîtresse :

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
mkdir -p ~/fwaudit/secrets ~/fwaudit/sauvegardes ~/.config/containers/systemd ~/.config/systemd/user
cd ~/fwaudit
tar -xf ~/fwaudit-1.0.0.tar
podman load -i fwaudit-1.0.0/image.tar
podman image inspect -f '{{.Id}}' fwaudit:1.0.0
cat fwaudit-1.0.0/IMAGE.txt
podman unshare chown 10001:10001 secrets sauvegardes
podman unshare chmod 0700 secrets sauvegardes
podman run --rm --network none -v ~/fwaudit/secrets:/secrets:z fwaudit:1.0.0 generate-master-key /secrets/master.key
```
L'identifiant affiché doit être l'empreinte « configuration » de `IMAGE.txt`.

**Copiez la clé maîtresse dans votre coffre-fort de mots de passe**, puis effacez l'écran. Sans elle, ni les fichiers
importés ni les sauvegardes ne sont lisibles. Pour l'afficher :

<!-- essai: non -->
```bash
podman unshare cat ~/fwaudit/secrets/master.key
```

Créez la clé TLS et la demande de certificat, en remplaçant `fwaudit.example.com` par le nom du serveur :

```bash
podman unshare openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=fwaudit.example.com" -addext "subjectAltName=DNS:fwaudit.example.com" \
  -keyout secrets/tls.key -out secrets/tls.csr
```
Faites signer `tls.csr` par votre autorité (`podman unshare cat secrets/tls.csr` l'affiche) et enregistrez le certificat
dans `secrets/tls.crt`. Pour un simple essai, un certificat auto-signé suffit :

```bash
podman unshare openssl req -x509 -key secrets/tls.key -in secrets/tls.csr -days 90 -copy_extensions copy -out secrets/tls.crt
```
Dans les deux cas :

```bash
podman unshare chown 10001:10001 secrets/tls.key secrets/tls.crt
podman unshare chmod 0400 secrets/tls.key secrets/tls.crt
```
Démarrez, avec une sauvegarde chaque nuit à 2 h 30 :

```bash
cp fwaudit-1.0.0/fwaudit.env.exemple fwaudit.env
cp fwaudit-1.0.0/podman/*.container fwaudit-1.0.0/podman/*.network fwaudit-1.0.0/podman/*.volume ~/.config/containers/systemd/
cp fwaudit-1.0.0/podman/*.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start fwaudit-web fwaudit-worker
systemctl --user enable --now fwaudit-sauvegarde.timer
timeout 60 sh -c 'until podman healthcheck run fwaudit-web < /dev/null; do sleep 1; done'
podman ps
```
`fwaudit-web` et `fwaudit-worker` doivent être démarrés. Créez enfin le premier administrateur ; la commande demande deux
fois le mot de passe :

<!-- essai: non -->
```bash
podman exec -it fwaudit-web fwaudit create-admin --username admin --display-name "Administrateur"
```
La suite se passe dans le navigateur, sur `https://127.0.0.1:8443` : voir l'étape 6 de `installation.md`.

## 3. Régler
Par défaut, l'application ne répond que sur le serveur lui-même. Pour l'ouvrir au réseau, créez `~/fwaudit/reseau.env` :

```text
FWAUDIT_BIND=0.0.0.0
FWAUDIT_PORT=8443
```
Limitez l'accès aux postes des auditeurs avec le pare-feu de l'hôte : `firewalld` et `ufw` s'appliquent ici normalement.

Limites d'import, poids du score et durée des sessions se règlent dans `~/fwaudit/fwaudit.env`. Après tout changement :

<!-- essai: non -->
```bash
systemctl --user restart fwaudit-web fwaudit-worker
```
Conservez `fwaudit.env`, même vide : les services en ont besoin. Logs : `journalctl --user -u fwaudit-web`.

## 4. Sauvegarder
La sauvegarde de chaque nuit est écrite dans `~/fwaudit/sauvegardes`, chiffrée et vérifiée. Pour en faire une tout de
suite, puis la contrôler :

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
cd ~/fwaudit
systemctl --user start fwaudit-sauvegarde
podman unshare ls -l sauvegardes
SAUVEGARDE=$(podman unshare ls sauvegardes | grep fwbackup | tail -n 1)
podman run --rm --network none --read-only --cap-drop all --security-opt no-new-privileges \
  -v fwaudit_data:/data -v ~/fwaudit/secrets/master.key:/run/secrets/fwaudit_master_key:ro,z \
  -v ~/fwaudit/sauvegardes:/sauvegardes:z fwaudit:1.0.0 restore --check "/sauvegardes/$SAUVEGARDE"
```
Copiez ces fichiers sur un autre serveur, et gardez la clé maîtresse à part. Effacez de temps en temps les plus
anciens, par exemple ceux de plus de 30 jours :

```bash
podman unshare find ~/fwaudit/sauvegardes -name '*.fwbackup' -mtime +30 -delete
```

## 5. Restaurer
Tout ce qui a été fait après la sauvegarde disparaît, et toutes les sessions sont fermées. `SAUVEGARDE` est ici la plus
récente ; donnez-lui un autre nom de fichier au besoin.

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
cd ~/fwaudit
SAUVEGARDE=$(podman unshare ls sauvegardes | grep fwbackup | tail -n 1)
systemctl --user stop fwaudit-web fwaudit-worker
podman run --rm --network none --read-only --cap-drop all --security-opt no-new-privileges \
  -v fwaudit_data:/data -v ~/fwaudit/secrets/master.key:/run/secrets/fwaudit_master_key:ro,z \
  -v ~/fwaudit/sauvegardes:/sauvegardes:z fwaudit:1.0.0 restore "/sauvegardes/$SAUVEGARDE"
systemctl --user start fwaudit-web fwaudit-worker
timeout 60 sh -c 'until podman healthcheck run fwaudit-web < /dev/null; do sleep 1; done'
podman exec fwaudit-web fwaudit verify-audit-log
```
Précautions et messages d'erreur : [`sauvegarde.md`](sauvegarde.md). Une sauvegarde faite sous Docker se restaure sous
Podman, et inversement, avec la même clé maîtresse.

## 6. Mettre à jour
Lisez `CHANGELOG.md`, vérifiez la signature du nouveau paquet, puis, avec votre compte d'administration, copiez-le comme
à l'étape 1 (commande `install`). Ensuite, avec le compte `fwaudit` :

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
cd ~/fwaudit
systemctl --user start fwaudit-sauvegarde
tar -xf ~/fwaudit-1.0.0.tar
podman load -i fwaudit-1.0.0/image.tar
systemctl --user stop fwaudit-web fwaudit-worker
cp fwaudit-1.0.0/podman/*.container fwaudit-1.0.0/podman/*.network fwaudit-1.0.0/podman/*.volume ~/.config/containers/systemd/
cp fwaudit-1.0.0/podman/*.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start fwaudit-web fwaudit-worker
timeout 60 sh -c 'until podman healthcheck run fwaudit-web < /dev/null; do sleep 1; done'
podman exec fwaudit-web fwaudit --version
podman exec fwaudit-web fwaudit verify-audit-log
```
Données, clé, certificat et réglages sont conservés. Gardez le répertoire de l'ancienne version quelques jours.

**Revenir en arrière** : arrêtez les deux services, recopiez les fichiers du répertoire `podman` de l'**ancienne** version,
lancez `systemctl --user daemon-reload`, puis restaurez la sauvegarde faite au début de cette étape (étape 5), avec
l'image de l'ancienne version.

## 7. Désinstaller, ou repartir de zéro
**Irréversible** : projets, configurations, comptes, clé et sauvegardes locales sont effacés. Copiez d'abord ailleurs une
sauvegarde et `master.key` si vous voulez pouvoir revenir en arrière. Avec le compte `fwaudit` :

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
cd ~
systemctl --user disable --now fwaudit-sauvegarde.timer
systemctl --user stop fwaudit-web fwaudit-worker fwaudit-network fwaudit-data-volume
rm ~/.config/containers/systemd/fwaudit* ~/.config/systemd/user/fwaudit*
systemctl --user daemon-reload
podman volume rm fwaudit_data
podman network rm fwaudit
podman image rm fwaudit:1.0.0
podman unshare rm -rf ~/fwaudit
```
Pour réinstaller, reprenez à l'étape 2. Pour supprimer aussi le compte, avec votre compte d'administration :

<!-- essai: arrêt -->
```bash
sudo loginctl disable-linger fwaudit
sudo loginctl terminate-user fwaudit
sudo userdel --remove fwaudit
```
