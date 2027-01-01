# Dossier pour la SSI et l'EDR

Ce qui s'exécute, ce qui est ouvert et ce qui est écrit. Menaces et risques résiduels : `modele-menaces.md`.

## Ce que contient le répertoire `ssi/` du paquet
| Fichier | Contenu |
|---|---|
| `rapport-scan.md` | résultat du scan, daté, par gravité |
| `scan-image.json`, `scan-embarque.json` | résultats complets de Grype |
| `base-vulnerabilites.txt` | date de la base de vulnérabilités utilisée |
| `sbom-image.json`, `sbom-embarque.json` | SBOM CycloneDX de l'image, et de HTMX |
| `composants-image.md` | composants, versions et licences |
| `modele-menaces.md` | menaces, mesures, risques résiduels |

`IMAGE.txt`, à la racine du paquet, donne les empreintes de l'image. Pour comparer avec un serveur :
`docker image inspect -f '{{.Id}}' fwaudit:1.0.0`.

Le scan date de la fabrication du paquet. Pour connaître les failles publiées depuis, soumettez `sbom-image.json` à un
scanner à jour.

## Exécution
| Élément | web | worker |
|---|---|---|
| Processus | un : `python … fwaudit serve` | un : `python … fwaudit worker` |
| Enfants | aucun ; Docker lance la sonde `fwaudit healthcheck` toutes les 60 s | aucun |
| Port | 8443/TCP (TLS 1.2 et 1.3), sur `127.0.0.1` par défaut | aucun réseau |
| Volume | `fwaudit_data` sur `/data` : `fwaudit.db`, `-wal`, `-shm` | idem |
| Secrets | clé maîtresse, certificat et clé TLS | clé maîtresse |
| Écriture | `/data`, et `/tmp` en mémoire, `noexec` | idem |

- Utilisateur 10001, racine en lecture seule, aucune capacité, `no-new-privileges`, aucun socket Docker.
- L'image n'a ni shell, ni gestionnaire de paquets, ni outil réseau. Binaires : Python et bibliothèques Alpine ou PyPI,
  non compressés et inventoriés dans le SBOM. Rien n'est téléchargé, généré ni exécuté depuis un répertoire temporaire.
- `fwaudit backup`, `restore`, `create-admin` et `verify-audit-log` sont lancés à la main ou par `cron`, dans la même
  image. Le temps d'une sauvegarde ou d'une restauration, une copie en clair de la base existe dans `/data`.

Pour une liste blanche, autorisez l'image par son empreinte plutôt que par son nom. Si l'EDR bloque ou signale
l'application, n'essayez pas de la masquer : transmettez ce document à l'équipe qui l'administre.

## Avec Podman, sans privilège
Mêmes processus, ports, limites et secrets ; différences :
- aucun démon et aucun processus root : tout appartient au compte `fwaudit`. L'utilisateur 10001 du conteneur correspond sur
  l'hôte au début de sa plage `/etc/subuid`, plus 10000 ;
- chaque conteneur a un processus `conmon` ; `web` y ajoute `rootlessport` et `slirp4netns` ou `pasta`, lancés par Podman ;
- `deployer.sh` est un script shell lisible, lancé avec `sudo` par l'administrateur, jamais par l'application : il crée le
  compte, puis tout le reste se fait sous ce compte. Ni téléchargement ni fichier temporaire ;
- services systemd de l'utilisateur : `fwaudit-web`, `fwaudit-worker`, et `fwaudit-sauvegarde` chaque nuit ;
- image et volume dans `/home/fwaudit/.local/share/containers` ; logs dans `journalctl` ;
- réseau `fwaudit` interne : le conteneur n'a aucune route vers l'extérieur.

## Réseau
L'application n'ouvre aucune connexion sortante : ni télémétrie, ni mise à jour, ni ressource externe. En plus :
- `worker` n'a pas de réseau ;
- sous Docker, le réseau de `web` est sans traduction d'adresse : il répond aux clients, mais ses propres paquets ne sont pas
  routables hors de l'hôte. Il peut encore joindre l'hôte lui-même, et un réseau qui aurait une route vers lui.

Pour une garantie indépendante de Docker, interdisez aussi les connexions sortantes de cet hôte sur votre pare-feu.

## Journaux
- Journal d'audit : dans la base, chaîné par empreinte, consultable par l'administrateur ; `fwaudit verify-audit-log` le
  contrôle. Il trace connexions, imports, modifications, exports et sauvegardes.
- Logs techniques : `docker compose logs`, 50 Mo au plus par service, sans secret ni contenu importé.
