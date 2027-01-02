# Du dépôt GitHub à l'application en service, pas à pas

Ce guide part du dépôt GitHub et se termine par un premier audit. Il emploie deux machines :

| | Poste connecté | Serveur isolé |
|---|---|---|
| Rôle | récupérer ou construire le paquet, le contrôler, le signer | faire tourner l'application |
| Internet | oui | **non** |
| Système | Linux x86-64, ou Windows avec WSL 2 et Ubuntu | Linux x86-64 avec systemd : RHEL 9, Ubuntu 24.04, Debian 13 |
| Logiciels | `git`, Podman 4.6 ou plus récent (ou Docker 25), Python 3.10 ou plus récent, `openssl` 3, `curl` | Podman 4.6 ou plus récent, `openssl` 3, `sudo` |
| Ressources | 5 Go de disque | 5 Go de mémoire, 2 Go de disque plus vos données, disque chiffré |

Compter une heure. **Docker n'est pas nécessaire** : tout se fait avec Podman, sans droit root pour construire ni pour faire
tourner l'application. Si vous préférez Docker, voir « Avec Docker » à la fin.

**Pour un simple essai sur une seule machine** : faites les parties 1 et 2B, passez les parties 3 et 5, faites la partie 4,
puis remplacez la partie 6 par cette commande. N'importez pas de données réelles dans cet essai.

<!-- essai: non -->
```bash
sudo bash paquet/fwaudit-1.0.0/podman/deployer.sh paquet/fwaudit-1.0.0.tar --sans-signature --nom fwaudit.example.com --admin admin
```

## 1. Récupérer les sources
Sur le poste connecté, installez d'abord les outils. Debian 13, Ubuntu 24.04 ou WSL 2 :

<!-- essai: non -->
```bash
sudo apt-get update
sudo apt-get install git curl unzip openssl python3 podman uidmap slirp4netns dbus-user-session
```
Vérifiez avec votre compte ordinaire, **sans `sudo`** : la version doit être 4.6 ou plus récente, et `grep` doit afficher une
ligne. Debian 12 fournit une version trop ancienne.

<!-- essai: non -->
```bash
podman --version
grep "^$USER:" /etc/subuid
```
Récupérez ensuite les sources :

<!-- essai: non -->
```bash
git clone https://github.com/jdeleplaire/FW-Exploration.git
cd FW-Exploration
git log -1 --format='%H %cs'
```
Notez l'identifiant affiché : il dit exactement quelle version vous déployez. **Toutes les commandes des parties 2 à 5 se
lancent dans ce répertoire.**

## 2. Obtenir le paquet
### A. Recommandé : le paquet publié par la CI
La CI ne publie un paquet qu'après l'avoir essayé et n'y avoir trouvé aucune faille haute ou critique.
1. Connectez-vous à GitHub et ouvrez, dans le dépôt, l'onglet **Actions**, puis le workflow **Security**.
2. Ouvrez la dernière exécution **verte** de la branche `main`.
3. En bas de page, dans **Artifacts**, téléchargez `paquet` et `dossier-ssi-image` (conservés 14 jours pour le premier).
4. Décompressez `paquet` dans un répertoire `paquet` des sources, puis passez à la partie 5 :

<!-- essai: non -->
```bash
unzip ~/paquet.zip -d paquet
```
**Aucune exécution verte, ou pas d'artefact `paquet` ?** Une faille sans correctif bloque la publication. Lisez
`rapport-scan.md` dans `dossier-ssi-image`, et attendez la reconstruction de la nuit. Pour un essai sans données réelles,
construisez le paquet vous-même.

### B. Construire l'image vous-même
La construction télécharge l'image Python, les paquets Alpine et les bibliothèques, toutes vérifiées par signature ou
empreinte. Compter 2 à 5 minutes. Gardez le nom complet de l'image : le serveur l'attend.

```bash
podman build --format docker -t docker.io/library/fwaudit:1.0.0 -f deploy/docker/Dockerfile .
podman run --rm --network none fwaudit:1.0.0 --version
```
La dernière commande doit afficher `fwaudit 1.0.0`.

## 3. Scanner l'image
Installez Grype, dont l'empreinte est vérifiée, et mettez sa base à jour :

```bash
GRYPE=0.124.0
curl -sSfL -o grype.tar.gz "https://github.com/anchore/grype/releases/download/v${GRYPE}/grype_${GRYPE}_linux_amd64.tar.gz"
echo "eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe  grype.tar.gz" | sha256sum --check --strict
tar -xzf grype.tar.gz grype
```
<!-- essai: non -->
```bash
./grype db update
```
Scannez l'image, puis HTMX, seul composant qui n'y est pas visible :

<!-- essai: non -->
```bash
mkdir -p ssi
podman save -o image.tar docker.io/library/fwaudit:1.0.0
./grype docker-archive:image.tar --fail-on high -o table -o json=ssi/scan-image.json -o cyclonedx-json=ssi/sbom-image.json
./grype sbom:deploy/sbom-embarque.json --fail-on high -o table -o json=ssi/scan-embarque.json
```
Le premier tableau concerne l'application, le second HTMX seulement : il faut les deux.

**Si Grype se termine par une erreur et affiche `High` ou `Critical`, n'allez pas plus loin pour un usage réel.** Mettez les
sources à jour (`git pull`), reconstruisez en ajoutant `--no-cache` à `podman build`, ou attendez le correctif. Il n'y a pas d'exception.

Ajoutez les deux rapports lisibles pour votre SSI :

<!-- essai: non -->
```bash
cp deploy/sbom-embarque.json ssi/
python3 scripts/component_list.py ssi/sbom-image.json ssi/sbom-embarque.json > ssi/composants-image.md
python3 scripts/scan_report.py ssi/scan-image.json ssi/scan-embarque.json > ssi/rapport-scan.md
```

## 4. Assembler le paquet
Seulement si vous avez construit l'image vous-même :

```bash
mkdir -p ssi
cp deploy/sbom-embarque.json ssi/
scripts/build_package.sh 1.0.0 ssi paquet
ls -l paquet
```
`paquet` contient `fwaudit-1.0.0.tar`, prêt à porter sur le serveur, et son empreinte `.sha256`. Pour recommencer, effacez
d'abord le répertoire `paquet`.

## 5. Signer et transférer
La signature prouve au serveur que le paquet vient bien de vous. Créez votre clé une seule fois, de préférence sur un poste
hors ligne : voir [`publication.md`](publication.md). Puis, pour chaque paquet, avec `fwaudit-signature.key` et
`fwaudit-signature.pub` dans le répertoire `paquet` :

```bash
cd paquet
sha256sum --check fwaudit-1.0.0.tar.sha256
openssl dgst -sha256 -sign fwaudit-signature.key -out fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
openssl dgst -sha256 -verify fwaudit-signature.pub -signature fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
```
Il faut lire `OK` puis `Verified OK`. Copiez ensuite sur le serveur, par clé USB ou `scp` :
- `fwaudit-1.0.0.tar` et `fwaudit-1.0.0.tar.sig` ;
- `fwaudit-signature.pub`, de préférence par un autre canal.

**Ne copiez jamais `fwaudit-signature.key`**, et ne la laissez pas dans les sources une fois la signature faite.

## 6. Préparer le serveur et déployer
Sur le serveur, avec un compte d'administration.

### Installer Podman
Depuis le miroir de paquets de votre entreprise ou le support d'installation. Red Hat Enterprise Linux 9 :

<!-- essai: non -->
```bash
sudo dnf install podman openssl
```
Ubuntu 24.04 ou Debian 13 :

<!-- essai: non -->
```bash
sudo apt-get install podman uidmap slirp4netns dbus-user-session openssl
```

### Vérifier la signature, puis extraire le script
Dans le répertoire qui contient les trois fichiers :

```bash
openssl dgst -sha256 -verify fwaudit-signature.pub -signature fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
tar -xf fwaudit-1.0.0.tar fwaudit-1.0.0/podman/deployer.sh
```
Si vous ne lisez pas `Verified OK`, arrêtez-vous : le fichier est abîmé ou ne vient pas de vous.

### Contrôler, puis déployer
Cette première commande ne modifie rien ; elle dit si le serveur convient :

```bash
sudo bash fwaudit-1.0.0/podman/deployer.sh fwaudit-1.0.0.tar --cle-publique fwaudit-signature.pub --verifier
```
Déployez, en remplaçant `fwaudit.example.com` par le nom du serveur :

<!-- essai: non -->
```bash
sudo bash fwaudit-1.0.0/podman/deployer.sh fwaudit-1.0.0.tar --cle-publique fwaudit-signature.pub \
  --nom fwaudit.example.com --admin admin
```
Le script demande deux fois le mot de passe de l'administrateur : 12 caractères au moins, sans l'identifiant. Rien ne
s'affiche pendant la saisie. Il se termine par `fwaudit 1.0.0 fonctionne` et la liste de ce qui reste à faire.

## 7. Mettre la clé maîtresse à l'abri
**À faire tout de suite.** Sans elle, ni les fichiers importés ni les sauvegardes ne sont lisibles, et personne ne peut la
recréer. Affichez-la, copiez-la dans votre coffre-fort de mots de passe, puis fermez le terminal :

<!-- essai: non -->
```bash
sudo -iu fwaudit podman unshare cat /home/fwaudit/fwaudit/secrets/master.key
```

## 8. Installer le certificat de votre autorité
Le certificat provisoire, valable 90 jours, provoque un avertissement du navigateur. Affichez la demande créée par le
script et faites-la signer :

<!-- essai: non -->
```bash
sudo -iu fwaudit podman unshare cat /home/fwaudit/fwaudit/secrets/tls.csr
```
Enregistrez le certificat reçu, suivi des certificats intermédiaires, dans `fwaudit.crt` (format PEM), puis :

<!-- essai: non -->
```bash
sudo bash fwaudit-1.0.0/podman/deployer.sh fwaudit-1.0.0.tar --cle-publique fwaudit-signature.pub --certificat fwaudit.crt
```
Pour employer une clé créée ailleurs, ajoutez `--cle-tls fwaudit.key`.

## 9. Ouvrir l'accès aux auditeurs
Par défaut, l'application ne répond que sur le serveur. Autorisez d'abord **le seul réseau des auditeurs**, ici
`198.51.100.0/24`, dans le pare-feu de l'hôte. Avec `firewalld` :

<!-- essai: non -->
```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="198.51.100.0/24" port port="8443" protocol="tcp" accept'
sudo firewall-cmd --reload
```
Avec `ufw` :

<!-- essai: non -->
```bash
sudo ufw allow from 198.51.100.0/24 to any port 8443 proto tcp
```
Le pare-feu de l'hôte doit être actif et refuser le reste : vérifiez-le avec `sudo firewall-cmd --state` ou
`sudo ufw status`. Ouvrez ensuite l'application au réseau :

<!-- essai: non -->
```bash
sudo bash fwaudit-1.0.0/podman/deployer.sh fwaudit-1.0.0.tar --cle-publique fwaudit-signature.pub --ecoute 0.0.0.0
```

## 10. Première connexion
L'horloge du serveur doit être juste, sinon les codes à 6 chiffres sont refusés : vérifiez avec `timedatectl`.
1. Ouvrez `https://fwaudit.example.com:8443`, ou `https://127.0.0.1:8443` sur le serveur.
2. Connectez-vous avec `admin` et le mot de passe choisi.
3. Dans une application d'authentification, ajoutez un compte par **saisie manuelle** de la « Clé secrète » affichée, puis
   entrez le code à 6 chiffres.
4. Dans **Utilisateurs**, créez un compte par personne, avec un mot de passe temporaire.
5. Ouvrez chaque compte et donnez-lui un rôle dans un projet, sous **Attributions** :

| Rôle | Droits |
|---|---|
| `admin` | comptes et tous les projets |
| `auditeur` | import, édition, analyse et exports dans ses projets |
| `lecteur` | consultation et rapports de ses projets |

## 11. Premier audit
1. Sur le pare-feu, exportez la configuration : **Device > Setup > Operations > Export named configuration snapshot**,
   fichier `running-config.xml`. Sur Panorama, même menu sous **Panorama > Setup > Operations**. Une archive
   *tech-support* (`.tgz`) convient aussi ; elle seule contient les compteurs d'utilisation des règles.
   Pour auditer Panorama et tous ses pare-feu à la fois : **Panorama > Setup > Operations > Export Panorama and
   devices config bundle**, puis importez l'archive telle quelle.
2. Dans fwaudit, page **Projets**, créez un projet et ouvrez-le.
3. Sous **Importer une configuration**, choisissez le fichier, puis **Importer**. Attendez l'état « analysé ».
4. Ouvrez la configuration, onglet **Analyse**, puis **Lancer l'analyse**. Avec Panorama, l'onglet **Arborescence** donne
   ensuite le score de chaque device group, template et pare-feu.
5. **Traiter les constats** : lisez un constat, corrigez la règle et notez le suivi, puis **Enregistrer et passer au
   suivant**. Les corrections vont dans une copie de travail ; analysez-la (onglet **Modifications**) pour voir le nouveau score.
6. Sous l'onglet **Analyse**, téléchargez les rapports PDF, Word ou Excel sous **Rapports**.

## 12. Vérifier les sauvegardes
Une sauvegarde chiffrée est faite chaque nuit à 2 h 30. Le lendemain, vérifiez qu'elle existe :

<!-- essai: non -->
```bash
sudo -iu fwaudit podman unshare ls -l /home/fwaudit/fwaudit/sauvegardes
```
**Copiez ces fichiers sur un autre serveur**, sans la clé maîtresse. Contrôle, effacement des anciennes et restauration :
étapes 4 et 5 de [`podman.md`](podman.md).

## Ensuite
- **Mettre à jour** : refaites les parties 1 à 5 avec la nouvelle version, puis lancez son `deployer.sh` avec
  `--cle-publique` seulement. Il sauvegarde d'abord, et conserve données, clé, certificat et réglages.
- **Régler** les limites d'import, le score ou les sessions : étape 3 de [`podman.md`](podman.md).
- **Désinstaller** : étape 7 de [`podman.md`](podman.md).
- **Dossier pour la SSI et l'EDR** : [`dossier-ssi.md`](dossier-ssi.md).

## Avec Docker
- Partie 1 : installez `docker.io` au lieu de Podman. Ajouter votre compte au groupe `docker` lui donne l'équivalent des droits
  root.
- Partie 2B : `docker build -t fwaudit:1.0.0 -f deploy/docker/Dockerfile .`
- Partie 3 : `docker save` au lieu de `podman save`. La partie 4 ne change pas : le script trouve l'image tout seul.
- Partie 6 : [`installation.md`](installation.md) si le serveur emploie aussi Docker. Dans ce cas, construisez avec Docker : un
  paquet construit avec Podman fonctionne, mais l'identifiant affiché à l'étape 2 peut différer de `IMAGE.txt`.

## En cas de problème
| Symptôme | Que faire |
|---|---|
| `curl : commande introuvable`, ou autre outil absent | installer les outils au début de la partie 1, puis relancer tout le bloc |
| `failed to catalog` avec Grype, ou `image … absente` | l'image n'est pas construite : partie 2B, avec le même compte |
| `podman build` échoue au téléchargement | proxy d'entreprise : définir `HTTPS_PROXY`, et vérifier l'accès à Docker Hub, PyPI et `cdn.alpinelinux.org` |
| `contient déjà fwaudit-1.0.0` | effacer le répertoire `paquet`, puis relancer l'assemblage |
| `signature incorrecte` | recopier le paquet et sa signature ; vérifier que la clé publique est la bonne |
| `cgroups v2 est nécessaire` | système trop ancien, ou réglé sur cgroups v1 : employer une version citée au début |
| `aucune plage pour fwaudit dans /etc/subuid` | `sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 fwaudit`, si cette plage est libre |
| `la session systemd du compte fwaudit n'a pas démarré` | sous Ubuntu ou Debian, installer `dbus-user-session`, puis relancer |
| `address already in use` | port pris : relancer avec `--port 9443`, par exemple |
| La page ne s'ouvre pas depuis un autre poste | partie 9 : `--ecoute 0.0.0.0` et pare-feu de l'hôte |
| Code à 6 chiffres refusé | horloge du serveur ou du téléphone |
| Autre erreur | `sudo journalctl _UID=$(id -u fwaudit) -n 50`, puis relancer le script : c'est sans danger |
