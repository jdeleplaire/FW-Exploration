# Phase 0 — Périmètre de la v1

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## 1. Constructeurs, versions et formats

Les numéros de version sont indicatifs : la liste exacte retiendra, au moment de chaque phase
constructeur, les branches **encore supportées** par l'éditeur (à vérifier sur ses pages de cycle de
vie à ce moment-là).

| Constructeur | Périmètre v1 | Formats de configuration | Formats de logs | Hors v1 |
|--------------|--------------|--------------------------|-----------------|---------|
| **Palo Alto** (1er, phase 3) | PAN-OS 10.2, 11.x, 12.x, pare-feu autonome, vsys multiples ; **Panorama** (phase 5.1, ADR-0015) : export de configuration, politique effective par pare-feu géré | `running-config.xml` (snapshot exporté) ; export de configuration Panorama | Export CSV de l'interface ; syslog au format CSV | Export natif d'un import Panorama |
| Fortinet | FortiOS 7.2, 7.4, 7.6, VDOM ; **FortiManager** (phase 5.2, ADR-0016) : révision de configuration de chaque équipement géré | Sauvegarde complète texte (`config … end`), **non chiffrée** ; révision téléchargée depuis FortiManager (même format) | syslog ou export disque au format clé=valeur | Lecture d'un ADOM ou d'un paquet de politique non installé |
| Check Point | Management R81.20 et R82, **multi-domaine** (phase 5.3, ADR-0017) ; Gaia | Politique : JSON produit par l'outil d'export de paquet de politique (Management API), archive tar.gz ; Gaia : `show configuration` (clish) pour l'accès d'administration | Log Exporter : syslog, CEF ou JSON | Anciens formats `objects_5_0.C` ; export régénéré chargeable sur un serveur (`mgmt_cli`, phase 8) |
| Cisco | ASA 9.x, contexte unique et multi-contexte ; **FTD et FMC** (phase 5.4, ADR-0018) | `show running-config` (et configuration système en multi-contexte) ; FMC : réponses JSON de l'API REST enregistrées, archive tar.gz | syslog ASA | Export `.sfo` du FMC ; export natif d'un import FMC |
| Juniper | SRX sous Junos supporté, systèmes logiques et tenants compris (phase 5.5, ADR-0019) | `show configuration \| display set` (prioritaire), XML (`\| display xml`), syntaxe à accolades | syslog structuré RFC 5424 (`RT_FLOW`) | VPN, instances de routage avancées ; lecture de Security Director |

Consoles centrales (décision du 2026-12-20) : import d'un **fichier exporté** depuis la console,
jamais de connexion à la console (C5). Une sous-phase par constructeur et sa console :
Panorama (5.1), puis Fortinet et FortiManager, Check Point et son serveur de management
(multi-domaine compris), Cisco ASA et FMC, Juniper SRX.

Périmètre fonctionnel commun : objets et groupes, politique de sécurité, NAT, routes statiques, accès
d'administration (services, AAA, NTP, syslog, SNMP, bannière). Hors v1 : VPN, routage dynamique,
QoS, haute disponibilité (préservés en `vendor_extensions` ou en blocs non interprétés).

## 2. Matrice RBAC (permission × rôle)

Toutes les permissions s'exercent **dans un périmètre** (client > site > projet, héritage descendant),
sauf celles marquées « global ».

| Permission | admin | auditeur | validateur | analyste | lecteur |
|------------|:-----:|:--------:|:----------:|:--------:|:-------:|
| Gérer utilisateurs, rôles, périmètres (global) | ✅ | | | | |
| Paramètres, mises à jour, packs de règles (global) | ✅ | | | | |
| Consulter le journal d'audit applicatif (global) | ✅ | | | | |
| Importer une configuration | | ✅ | | ✅ | |
| Consulter configurations, NIR, constats | | ✅ | ✅ | ✅ | ✅ |
| Lancer un audit, générer un rapport | | ✅ | | | |
| Exporter un rapport | | ✅ | ✅ | ✅ | |
| Importer et analyser des logs | | ✅ | | ✅ | |
| Proposer un plan de durcissement | | ✅ | | | |
| Approuver ou rejeter un plan | | | ✅ (jamais le sien) | | |
| Exporter un plan approuvé | | ✅ | ✅ | | |
| Lancer une conversion | | ✅ | | | |
| Supprimer une configuration ou des logs | | ✅ | | | |

Points de décision :
- **Admin sans accès aux données** : par défaut, `admin` administre mais ne voit pas les
  configurations (séparation des rôles) ; un administrateur peut se voir attribuer en plus un rôle
  métier sur un périmètre, attribution tracée. **[À VALIDER]**
- L'analyste peut importer une configuration pour y rattacher des logs (§6 : « import et analyse de
  logs »). **[À VALIDER]**

## 3. Glossaire
- **NIR** : représentation intermédiaire neutre (ADR-0001, ADR-0004).
- **Contexte** : VDOM (FortiOS), vsys (PAN-OS), contexte (ASA), instance logique (SRX), domaine (CP).
- **Périmètre** : nœud client, site ou projet servant au cloisonnement des données.
- **Constat** : résultat d'une règle d'audit sur un élément du NIR.
- **Plan de durcissement** : ensemble de modifications du NIR et son rendu natif, soumis à
  approbation.
- **Pack de règles** : ensemble versionné de règles d'audit YAML, mis à jour indépendamment du code.
