# fwaudit

Application web d'audit de configurations firewall, **hors ligne**, en français.
V1 : Palo Alto PAN-OS et Panorama. Aucune connexion ni écriture vers un équipement.

> **Statut :** refonte en cours. Phases, décisions et avancement : [`docs/PLAN.md`](docs/PLAN.md).

## Essayer le socle
Prérequis : Docker et Compose (rootless possible). Dans `deploy/docker`, avec l'image chargée
(`docker build -t fwaudit:0.0.0 -f deploy/docker/Dockerfile .` depuis la racine, sur un poste connecté) :

```bash
mkdir -m 0700 secrets && sudo chown 10001:10001 secrets
docker run --rm --network none -v "$PWD/secrets:/out" fwaudit:0.0.0 generate-master-key /out/master.key
```
Déposer (avec `sudo`) le certificat et sa clé dans `secrets/tls.crt` et `secrets/tls.key`, puis :
```bash
sudo chown 10001:10001 secrets/tls.crt secrets/tls.key && sudo chmod 0400 secrets/tls.key
docker compose up -d --wait
docker compose exec web fwaudit create-admin --username admin --display-name "Administrateur"
```
L'application répond sur `https://127.0.0.1:8443`. En mode rootless, l'utilisateur 10001 du conteneur
correspond à un identifiant décalé sur l'hôte (plage de `/etc/subuid`) : l'utiliser à la place de 10001.
**Sauvegarder `master.key` à part** : sans elle, les fichiers importés sont illisibles. Guides complets en phase 7.

## Documentation
- Plan, architecture, dépendances, processus, ports et volumes : [`docs/PLAN.md`](docs/PLAN.md)
- Modèle de menaces : [`docs/securite/modele-menaces.md`](docs/securite/modele-menaces.md)
- Référentiels : [`docs/referentiels/`](docs/referentiels/README.md)
- Vulnérabilités : [`SECURITY.md`](SECURITY.md) ; contribution : [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Confidentialité
Ce dépôt ne doit **jamais** contenir de configuration, de log ou de donnée réelle.
