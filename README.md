# fwaudit

Application web d'audit de configurations firewall, **hors ligne**, en français.
V1 : Palo Alto PAN-OS et Panorama. Aucune connexion ni écriture vers un équipement.

> **Statut :** version 1.0.0 en préparation. Phases, décisions et avancement : [`docs/PLAN.md`](docs/PLAN.md).

## Installer
**Pas à pas depuis ce dépôt, jusqu'au premier audit : [`docs/guides/depuis-github.md`](docs/guides/depuis-github.md).**

Avec un paquet déjà obtenu :
Suivre [`docs/guides/installation.md`](docs/guides/installation.md) : serveur Linux avec Docker, sans internet.
Sans Docker ni droits root : [`docs/guides/podman.md`](docs/guides/podman.md).

Construire l'image depuis les sources, sur un poste connecté :
```bash
podman build --format docker -t docker.io/library/fwaudit:1.0.0 -f deploy/docker/Dockerfile .
```

## Documentation
- Guides : [installation et désinstallation](docs/guides/installation.md), [mise à jour](docs/guides/mise-a-jour.md),
  [sauvegarde et restauration](docs/guides/sauvegarde.md), [publication](docs/guides/publication.md)
- Dossier pour la SSI et l'EDR : [`docs/guides/dossier-ssi.md`](docs/guides/dossier-ssi.md)
- Plan, architecture et dépendances : [`docs/PLAN.md`](docs/PLAN.md)
- Modèle de menaces : [`docs/securite/modele-menaces.md`](docs/securite/modele-menaces.md)
- Référentiels : [`docs/referentiels/`](docs/referentiels/README.md)
- Vulnérabilités : [`SECURITY.md`](SECURITY.md) ; contribution : [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Confidentialité
Ce dépôt ne doit **jamais** contenir de configuration, de log ou de donnée réelle.
