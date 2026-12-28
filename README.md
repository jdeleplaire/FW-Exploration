# fwaudit

Plateforme auto-hébergée, **fonctionnant hors ligne**, d'import, d'audit, de durcissement et de conversion
de configurations de firewalls multi-constructeurs (Palo Alto, Fortinet, Check Point, Cisco, Juniper).

> **Statut :** phase 6 — conversion entre toute paire de constructeurs, relecture et comparaison règle par règle, rapport des pertes, acquittement avant export (ADR-0020), en attente de validation. Phases 0 à 5.5 livrées et validées (socle, NIR, audit, imports Palo Alto et Panorama, Fortinet, Check Point, Cisco, Juniper).

## Fonctionnalités cibles
- Import de configurations des 5 constructeurs et normalisation dans un **modèle neutre (NIR)**.
- Rattachement de **logs** aux configurations importées (usage des règles, règles mortes, sur-ouvertures).
- **Audit** selon les recommandations constructeur et **ANSSI**, avec rapports exportables.
- **Durcissement** : plans de remédiation en syntaxe native, diff, approbation à 4 yeux, export (jamais de push sur équipement).
- **Conversion** inter-constructeurs via le NIR, avec rapport des éléments non traduisibles.
- Gestion des utilisateurs, MFA, **RBAC** par rôle et par périmètre, journal d'audit applicatif.
- **Mises à jour hors ligne** par paquets signés (code, dépendances, packs de règles).

## Déploiement cible
- Serveur Linux (service systemd) ou Docker / Docker Compose, sans accès Internet.

## Documentation
- Cahier des charges / prompt de développement : [`docs/prompts/PROMPT_MAITRE.md`](docs/prompts/PROMPT_MAITRE.md)
- Décisions d'architecture : [`docs/adr/`](docs/adr/)
- Déploiement en lab : [`docs/guides/deploiement-lab.md`](docs/guides/deploiement-lab.md)
- Importer l'export d'une console centrale (Panorama, FortiManager, Check Point, Cisco FMC) : [`docs/guides/import-console-centrale.md`](docs/guides/import-console-centrale.md)
- Convertir une configuration : [`docs/guides/convertir-configuration.md`](docs/guides/convertir-configuration.md)
- Ajouter un constructeur : [`docs/guides/ajout-constructeur.md`](docs/guides/ajout-constructeur.md)
- Écrire une règle d'audit : [`docs/guides/ecrire-regle-audit.md`](docs/guides/ecrire-regle-audit.md)
- Cadrage de la phase 0 : [`docs/phase0/`](docs/phase0/)
- Modèle de menaces : [`docs/securite/modele-menaces.md`](docs/securite/modele-menaces.md)
- Sécurité et signalement de vulnérabilités : [`SECURITY.md`](SECURITY.md)
- Contribution : [`CONTRIBUTING.md`](CONTRIBUTING.md)

## ⚠️ Confidentialité
Ce dépôt ne doit **jamais** contenir de configuration, de log ou de donnée réelle.
Voir `CONTRIBUTING.md` et les garde-fous `pre-commit`.
