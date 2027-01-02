# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) — versionnement sémantique.

## [Non publié]
### Phase 9 : traitement des constats sur un seul écran (2027-01-02)
- Bouton « Traiter les constats » : liste filtrée à gauche, constat à droite, avec la règle modifiable et le suivi.
- « Enregistrer et passer au suivant » enregistre la règle dans la copie de travail et le suivi, sans recharger la page.
- Champs à revoir signalés ; déplacement, suppression et correctif automatique accessibles depuis le constat.
- Une règle corrigée passe le constat à « Corrigé ». Une saisie non enregistrée n'est jamais abandonnée sans confirmation.

### Phase 8 : Panorama et tous ses pare-feu (2027-01-02)
- Import de l'archive « Panorama and devices config bundle » : chaque pare-feu est audité sur sa configuration complète,
  règles et réglages de Panorama compris, dans l'ordre réel ; remplacements locaux signalés.
- Onglet « Arborescence » : device groups, templates et piles avec leur héritage, et pare-feu.
- Audit par héritage : un constat hérité est compté une seule fois, au niveau à corriger ; filtres par niveau et par pare-feu.
- Scores par device group, template, pile et pare-feu, et score moyen des pare-feu ; repris dans les rapports.
- Une règle partagée masquée pour une partie des pare-feu n'est plus désactivée partout par le correctif automatique.
- Plan d'action Excel et CSV : colonnes « Niveau à corriger » et « Concerne » (**rupture** pour un script qui lit le CSV).
- Réglage `max_archive_kept_mb`. Migration 0006, appliquée au démarrage ; exports Panorama à réimporter.

### Guide complet depuis GitHub (2027-01-01)
- `docs/guides/depuis-github.md` : obtenir ou construire le paquet, le scanner, le signer, le déployer, puis faire un premier audit.
- Docker n'est plus nécessaire : construction, scan, assemblage et déploiement se font avec Podman seul, sans privilège.
- Ce guide indique comment installer les outils du poste connecté.

### Podman sans privilège (2027-01-01)
- Installation possible avec Podman rootless, sans Docker ni démon : services systemd (Quadlet) dans `podman/`, durcis comme
  sous Docker, réseau sans sortie, sauvegarde chaque nuit. Guide `docs/guides/podman.md`, essayé par la CI sous Podman 5.7.
- Script `podman/deployer.sh` : installe ou met à jour en une commande, après vérification de la signature et sauvegarde.

### Refonte, phase 7 : paquet hors ligne (2027-01-01)
- Version 1.0.0. Paquet pour serveur isolé : image, fichier Compose, guides, SBOM, licences, rapport de scan, empreintes.
- Commandes `fwaudit backup` et `fwaudit restore` (`--check` pour vérifier) : sauvegarde chiffrée, service en marche.
- Guides : installation et désinstallation, mise à jour et retour arrière, sauvegarde, dossier SSI, publication signée.
- La CI exécute les guides sans réseau et ne publie le paquet que si le scan est conforme.
- Essai du paquet en CI : environnement vierge, indépendant du serveur qui l'exécute.
- Le conteneur web ne peut plus joindre internet. Réglages facultatifs dans `fwaudit.env`.

### Refonte, phase 6 : rapports et exports (2027-01-01)
- Rapport PDF refait et nouveau rapport Word : synthèse pour la direction, détail technique, méthode et limites ; même
  contenu en HTML.
- Nouveau plan d'action Excel : synthèse, constats filtrables avec responsable et échéance à remplir, contrôles.
- CSV : même plan d'action, colonnes revues (**rupture** pour un script qui lirait l'ancien CSV).
- Suivi, commentaires, exceptions et score du jour dans les rapports ; copie de travail signalée.
- Dépendances ajoutées, prévues au plan : `python-docx` 1.2.0 et `xlsxwriter` 3.3.8.

### Refonte, phase 5 : édition et commandes set (2027-01-01)
- Copie de travail par configuration, l'original restant intact : modifier, renommer, activer, désactiver, déplacer, créer
  et supprimer une règle ; historique, annulation, différences, nouvelle analyse et comparaison des scores.
- Règle Panorama modifiée dans tous les pare-feu qui la portent ; règle poussée par Panorama non modifiable localement.
- Correctif depuis un constat, pour une règle ou toutes celles du contrôle ; packs `anssi` et `paloalto` 2.1.0.
- Commandes PAN-OS d'application et de retour arrière, adaptées au pare-feu, au vsys ou à Panorama, à relire avant usage.
- Nouvelle permission de modification : administrateur et auditeur. Le lecteur consulte les différences.
- Migration 0005, appliquée au démarrage ; exports Panorama à réimporter avant modification.

### Refonte, phase 4 : moteur d'audit, score et suivi (2027-01-01)
- Quatre résultats par contrôle : conforme, non conforme, non applicable, indéterminé ; preuve jointe à chaque constat.
- Règles masquées et redondantes : zones, adresses, utilisateurs, applications, services, catégories d'URL, négations,
  action, pré et post-règles, réunion de règles ; indéterminé en cas de doute.
- Nouveaux contrôles : règle redondante, règle jamais utilisée (si l'archive a les compteurs), objets en double,
  chiffrement VPN faible. Packs `anssi` et `paloalto` 2.0.0, nouveau pack `fwaudit` 1.0.0, moteur 2.0.0.
- Onglet Analyse : score, constats filtrés et paginés, fiche avec preuve, recommandation, référence et lien.
- Suivi des constats : statut, commentaire, exception justifiée avec date de fin ; conservé d'une analyse à l'autre.
- Score sur les cartes de l'accueil, et tri par score ; poids configurables.
- Plages horaires ponctuelles lues : une règle expirée est détectée.
- Migration 0004, appliquée au démarrage ; analyses antérieures à relancer.

### Refonte, phase 3 : onglets Sécurité et Système (2027-01-01)
- Onglet Sécurité : règles, NAT, objets, groupes, services, applications, listes d'URL, profils ; onglet Système :
  interfaces, zones, routage, administration, services, HA, VPN, autres réglages, éléments non reconnus.
- Recherche globale (nom, adresse, objet utilisé, étiquette), filtres par colonne, pagination côté serveur.
- Fiche de chaque élément : valeurs, origine, emplacement dans le fichier, « où est utilisé cet élément ? ».
- Référence non résolue signalée partout où elle est citée ; secrets masqués.
- Filtres enregistrés par utilisateur (migration 0003, appliquée au démarrage).
- HTMX 2.0.11 embarqué et scanné en CI ; CSP ouverte aux seuls scripts locaux.

### Refonte, phase 2 : parseurs et modèle neutre (2027-01-01)
- Import des archives tech-support (`.tgz`) : lecture en flux, bornée ; modèle, version et compteurs de règles.
- Origine de chaque règle, objet et valeur ; objets surchargés ; politique poussée par Panorama lue dans une
  configuration fusionnée ; règles par défaut affichées, redéfinitions comprises.
- Nouveaux éléments : catégories et listes d'URL, listes externes, groupes et filtres d'applications, contenu des
  profils de sécurité, profils de log, HA, IKE, IPsec, profils cryptographiques, routage dynamique.
- Élément connu mais non interprété : conservé valeur par valeur ; élément inconnu : signalé.
- Masquage étendu : valeurs chiffrées PAN-OS, clés PEM et mots de passe dans les URL, quelle que soit la balise.
- Index SQLite du modèle (migration 0002) ; modèle neutre 1.1.0. Configurations à réimporter.

### Refonte, phase 1 : socle (2027-01-01)
- Périmètre réduit à Palo Alto PAN-OS et Panorama ; autres constructeurs, conversion et ADR retirés.
- **Rupture** : SQLite remplace PostgreSQL, sans reprise des données ; configurations à réimporter.
- Trois rôles (administrateur, auditeur, lecteur) attribués par projet ; l'administrateur voit tous les projets.
- Accueil : une carte par projet, recherche, tri, création. Matrice des rôles et des routes testée.
- Deux conteneurs d'une image Alpine sans shell ni gestionnaire de paquets ; TLS dans l'application, sans nginx.
- Worker sans réseau ni sous-processus ; analyse bornée en taille, éléments et durée ; aucun nouvel essai.
- Connexion limitée aussi par adresse ; corps de requête bornés avant lecture ; recherches absentes des logs.
- CI : scan bloquant dès la gravité haute sans exception, SBOM, licences, rapport daté, test sans réseau.
- Référentiels ANSSI et Palo Alto lus et catalogués (`docs/referentiels/`) ; packs de règles 1.1.0 : recommandation
  ou section citée pour chaque contrôle, 18 références vérifiées sur 22. Six guides de l'ANSSI ajoutés (Licence Ouverte).

### Ajouté
- Initialisation du dépôt : structure, garde-fous de confidentialité, CI qualité et sécurité, prompt maître, ADR-0001.
- Phase 0 : décisions de cadrage, relevé des versions, périmètre v1 et matrice RBAC (`docs/phase0/`).
- ADR-0002 à ADR-0010 (acceptés le 2026-12-19) : stack, dépendances, NIR détaillé, mise à jour hors ligne,
  interface sans JavaScript, tâches longues et logs volumineux, isolation des imports, déploiement,
  clé de signature.
- Modèle de menaces STRIDE (`docs/securite/modele-menaces.md`).
- Tests du hook anti-données réelles ; `uv.lock`.
- Phase 1 — socle :
  - noyau : configuration (TOML + variables `FWAUDIT_*`), journaux JSON, horloge injectable,
    chiffrement AES-256-GCM des secrets avec clé maîtresse ;
  - base de données PostgreSQL (SQLAlchemy 2, migrations Alembic) : utilisateurs, périmètres
    client > site > projet, rôles, sessions, journal d'audit, file de tâches ;
  - authentification : Argon2id, politique de mot de passe, TOTP obligatoire (RFC 6238, anti-rejeu),
    verrouillage progressif, sessions côté serveur, CSRF, contrôle d'origine ;
  - RBAC à cinq rôles avec héritage de périmètre et anti auto-escalade ;
  - journal d'audit chaîné (SHA-256), append-only garanti par trigger, vérification d'intégrité ;
  - interface web sans JavaScript (connexion, MFA, mot de passe, administration des utilisateurs,
    rôles, périmètres, journal) et API `/api/v1` (santé, identité) ;
  - CLI `fwaudit` : clé maîtresse, migrations, administrateur initial, vérification du journal,
    serveur web, worker ;
  - déploiement : Dockerfile multi-étapes non root, Compose durci, nginx TLS, unités systemd durcies ;
  - CI : tests d'intégration PostgreSQL, seuil de couverture 95 % sur les paquets critiques,
    contrôle des dépendances (ADR) et de l'absence de télémétrie, scan d'image Grype ;
  - test automatisé bloquant toute connexion réseau sortante (C5).

- Phase 2 — modèle neutre (NIR) 1.0.0 (`src/fwaudit/model/`) :
  - ensembles d'intervalles et de pavés à algèbre exacte, ensembles d'adresses (IPv4, IPv6, FQDN et
    masques non contigus opaques) et de services (protocole, ports, ICMP) ;
  - éléments du NIR (Pydantic v2, immuables) : identifiants déterministes, `source_ref`,
    `vendor_extensions`, objets, groupes, règles, NAT, routes, administration, blocs non reconnus,
    secrets remplacés par référence ;
  - document toujours valide (références, types, cycles, doublons), JSON canonique, migrations,
    équivalence sémantique pour les tests aller-retour, rapport de conversion ;
  - schéma JSON exporté (`docs/nir/schema-1.0.0.json`, commande `fwaudit export-nir-schema`) ;
  - tests par propriétés (hypothesis), profil CI à 300 exemples par propriété.

- Phase 3 — premier constructeur, PAN-OS :
  - XML sûr (`core/xml.py`, lxml, ADR-0003) : DOCTYPE refusé, profondeur bornée, commentaires
    retirés ; lxml importé nulle part ailleurs (test d'architecture) ;
  - parseur PAN-OS → NIR (`parsers/paloalto`) : détection par le contenu, multi-vsys, objets
    partagés, interfaces, zones, routes, règles de sécurité et NAT, administration ; secrets
    masqués avant analyse (empreinte HMAC, clé dérivée) ; éléments non compris conservés sans
    perte ; aucune règle élargie par une lecture ambiguë (point BLOQUANT) ;
  - renderer NIR → PAN-OS (`renderers/paloalto`) : export seulement, blocs non analysés réinsérés à
    leur position, rapport des pertes ; aller-retour équivalent sur les jeux synthétiques ;
  - pipeline d'import : table `config_imports` (migration 0002), original chiffré par enveloppe,
    tâche `config.import` analysée dans un sous-processus borné (`python -I`, `setrlimit`, délai,
    JSON uniquement), journal d'audit ;
  - interface (dépôt, liste, fiche avec rapport, téléchargement du NIR et de la configuration
    régénérée, suppression) et API `/api/v1/imports` (en-tête `X-CSRF-Token`, jeton fourni par
    `/api/v1/me`), contrôlées par périmètre ;
  - ADR-0012 (correspondance PAN-OS ↔ NIR, points à vérifier), amendement de l'ADR-0008, guide
    d'ajout d'un constructeur ; dépendances `lxml` et `types-lxml` (développement) ;
  - test de cohérence entre modèles ORM et migrations.

- Phase 4 — audit :
  - moteur de règles déclaratif (`audit/`, ADR-0013) :
    - règles YAML validées par un schéma (champs inconnus refusés, profondeur bornée) et des
      contrôles de cohérence (faits connus, opérateurs compatibles, identifiants uniques) ;
    - faits calculés sur le NIR, prudents (inconnu ≠ faux) ;
    - analyse de masquage par opérations d'ensembles ;
    - erreurs isolées par règle ;
    - moteur pur, sans base ni web ;
  - packs `anssi` 1.0.0 (17 règles : filtrage, administration, journalisation) et `paloalto` 1.0.0
    (5 règles), **toutes marquées `reference_a_verifier`** ;
  - jeu synthétique `tests/fixtures/synthetic/audit/audit_cases.xml` : chaque règle livrée est
    vérifiée par un cas ;
  - rapports (`reports/`) :
    - HTML autonome (CSS en ligne, aucun script, CSP intégrée) ;
    - PDF par un générateur interne sans dépendance (ADR-0014, à valider) ;
    - CSV protégé contre l'injection de formules ;
    - JSON revalidable ;
  - exécution :
    - table `audit_runs` (migration 0003) et tâche `audit.run` ;
    - lancement depuis la fiche d'un import, page de résultat, téléchargement des rapports ;
    - API `/api/v1/audit-packs`, `/api/v1/imports/{id}/audits`, `/api/v1/audits/{id}` et
      `/api/v1/audits/{id}/report` ;
    - contrôles par périmètre (`audit.run`, `report.export`) et journal d'audit ;
  - paramètre `rules_dir` (`/opt/fwaudit/rules`), règles copiées dans l'image Docker ;
  - guide « Écrire une règle d'audit » ;
  - tests d'architecture : domaine (`model`, `audit`, `hardening`, `reports`) indépendant de
    l'infrastructure, YAML lu uniquement par `safe_load` ;
  - dépendances `pyyaml` et `types-pyyaml` (développement), fiches dans l'ADR-0003.
- Phase 5.1 — import Panorama (ADR-0015) :
  - import d'un **fichier exporté** de Panorama, sans connexion à la console (C5) ; détection
    automatique, le parseur PAN-OS laissant désormais ces exports au parseur Panorama ;
  - une politique effective par pare-feu géré et par vsys : pré-règles de `shared`, des device
    groups de la racine vers la feuille, post-règles en sens inverse, ciblage des règles
    (`target`, `negate`) ; origine de chaque règle en extension ;
  - objets résolus comme sur le pare-feu (le device group le plus bas l'emporte) ;
  - zones, interfaces, routes et administration tirées de la pile de templates superposée,
    variables résolues (valeur propre à l'équipement, de la pile, puis du template) ; références
    d'origine pointant dans le template ;
  - Panorama audité comme un équipement (comptes, bannière, réglages système) ;
  - objets hérités exclus du constat « objet inutilisé » par pare-feu (origine `inherited`) ;
  - export natif refusé pour un import Panorama (lien masqué, message explicite) ;
  - guide « Importer l'export d'une console centrale » ;
  - fixtures synthétiques `tests/fixtures/synthetic/parsers/panorama/` et test d'équivalence avec
    un pare-feu autonome de même contenu ; tests de robustesse par mutation.
- Phase 5.2 — FortiOS et FortiManager (ADR-0016) :
  - détection et parseur de la sauvegarde CLI FortiOS 7.2 à 7.6 (avec ou sans VDOM) vers le NIR :
    interfaces, zones, adresses v4/v6 et groupes, services et groupes, horaires, politique,
    VIP `static-nat` et NAT de règle, pools d'adresses, routes statiques, administration ;
  - lecteur et écrivain CLI partagés (`vendors/fortinet_cli.py`), profondeur bornée, erreurs
    d'analyse explicites ; secrets remplacés par une empreinte dès l'analyse ;
  - renderer FortiOS : régénération d'une sauvegarde, réinsertion des blocs non analysés dans
    l'ordre du document, aller-retour équivalent et stable sur trois fixtures synthétiques et sous
    mutations (Hypothesis) ; conversion Palo Alto → Fortinet par le NIR ;
  - FortiManager : import de la révision de configuration de chaque équipement géré ; gestion
    centrale relevée et signalée ;
  - pack d'audit `rules/fortinet` 1.0.0 (trois règles, `reference_a_verifier: true`) et indices
    d'origine des objets Fortinet pour l'audit ;
  - guide « Importer l'export d'une console centrale » : section FortiManager.
- Phase 5.3 — Check Point : management, multi-domaine et Gaia (ADR-0017) :
  - parseur de la politique (`checkpoint.management`) : archive `.tar.gz` ou JSON de la Management
    API ; un équipement par passerelle avec sa politique effective (« Install On », couches
    ordonnées, couches en ligne mises à plat, couche globale et règles de domaine), NAT, objets ; un
    contexte par domaine pour ce qu'aucune politique n'utilise ;
  - lecture d'archive bornée, en mémoire (taille, taux de compression, nombre d'entrées ; liens et
    chemins sortants refusés) ; secrets masqués dès la lecture ;
  - parseur du système Gaia (`checkpoint.gaia`, `show configuration`) : interfaces, routes,
    comptes, NTP, SNMP, syslog, AAA, bannière, délai de session ;
  - renderer Check Point (JSON aux formes de la Management API, ou commandes Gaia), aller-retour
    équivalent et stable, y compris sous altérations aléatoires ;
  - conversion depuis une politique à couches : points bloquants dans les renderers PAN-OS et
    FortiOS pour les couches complémentaires et les règles approchées ;
  - pack d'audit `rules/checkpoint` 1.0.0 (trois règles, `reference_a_verifier: true`) ;
  - guide « Importer l'export d'une console centrale » : section Check Point.
- Phase 5.4 — Cisco : ASA, FTD et FMC (ADR-0018) :
  - parseur de `show running-config` (`cisco.asa`) : ASA simple ou multi-contexte, et FTD ; objets,
    access-lists d'interface et globale, NAT, routes, administration ; une entrée non comprise est
    conservée à sa place et bloquante, jamais élargie ;
  - parseur des politiques FMC (`cisco.fmc`) : réponses JSON de l'API REST enregistrées dans un
    fichier ou une archive ; politique effective par pare-feu (héritage, action par défaut), NAT ;
    lecture seule ;
  - renderer ASA : lignes d'origine réécrites à l'identique tant que rien n'a changé ; aller-retour
    équivalent et stable, y compris sous altérations aléatoires ;
  - conversion : vers l'ASA, une autorisation qui perdrait un critère est écrite inactive ; depuis
    Cisco, points bloquants pour les adresses traduites, les flux permis par niveau de sécurité et
    les access-lists sortantes ;
  - pack d'audit `rules/cisco` 1.0.0 (quatre règles, `reference_a_verifier: true`) ;
  - guide « Importer l'export d'une console centrale » : section Cisco.
- Phase 5.5 — Juniper SRX (ADR-0019) :
  - parseur `juniper.junos` : commandes `set`, accolades et XML ramenés à une même lecture ; groupes
    de configuration, `deactivate`, systèmes logiques et tenants ; politiques de paires de zones et
    globales, carnets d'adresses par zone, trois familles de NAT, administration ;
  - renderer Junos (commandes `set`) : lignes d'origine conservées tant que rien n'a changé ;
    aller-retour équivalent et stable, y compris sous altérations aléatoires ;
  - conversion : vers Junos, politiques globales pour garder l'ordre, autorisation qui perdrait un
    critère écrite désactivée ; depuis Junos, points bloquants pour les adresses traduites, la zone
    `junos-host`, le mode paquet et les règles approchées ;
  - pack d'audit `rules/juniper` 1.0.0 (cinq règles, `reference_a_verifier: true`) ;
  - guide « Importer l'export d'une console centrale » : section Juniper.
- Phase 6 — conversion (ADR-0020) :
  - conversion d'un équipement importé vers tout autre constructeur, par le NIR, dans le worker ;
  - contrôle indépendant : la configuration produite est relue par le parseur cible en sous-processus
    isolé, puis comparée règle par règle ; tout écart non déclaré par le renderer est ajouté au rapport,
    en point bloquant s'il peut ouvrir du trafic ;
  - page de comparaison avant / après sans JavaScript, rapports HTML, PDF, CSV et JSON, API ;
  - export refusé tant que les points bloquants ne sont pas acquittés avec un motif ; demande,
    acquittement et exports journalisés ;
  - table `conversion_runs` (migration 0004) ;
  - guide « Convertir une configuration ».
- Guide de déploiement en lab : procédure de mise à jour (§ 6), en Docker Compose et en systemd, avec
  sauvegarde préalable, contrôles et retour arrière.
- Guide de déploiement en lab : désinstallation et remise à zéro (§ 7), en Docker Compose et en
  systemd.

### Modifié
- Refonte, phase 0 : `CLAUDE.md` réécrit, `docs/PLAN.md` créé, modèle de menaces réécrit, `docs/ref/` exclu de Git. Aucun code modifié ni supprimé.
- Périmètre v1 : Panorama y entre (prévu en v1.1), à la demande du responsable du projet.
- Périmètre v1 : FortiManager couvert par import de la révision de chaque équipement géré.
- Périmètre v1 : serveur Check Point multi-domaine couvert (phase 5.3).
- Périmètre v1 : FTD et FMC couverts (phase 5.4).
- Périmètre v1 : systèmes logiques et tenants Juniper couverts (phase 5.5).
- Conservation des lignes d'origine déplacée dans `vendors/provenance.py` (commune à Cisco et Juniper).
- Lecture bornée d'archive déplacée de `parsers/checkpoint` vers `parsers/archive.py` (commune à
  Check Point et au FMC).
- Audit : une règle dont les services ne sont qu'approchés n'est plus tenue pour un rejet final.
- Constante `paloalto.services_only` déplacée dans `vendors/paloalto.py` (partagée avec l'audit).
- Tests d'intégration : fixtures `tree` et `client` mutualisées dans `conftest.py`.
- Guide de déploiement en lab (`docs/guides/deploiement-lab.md`) ; Compose : sonde HTTP désactivée
  pour `migrate` et `worker`, qui n'exposent aucun port.
- Paramètres `max_config_mb`, `parse_timeout_seconds`, `parse_memory_mb` ; unité systemd du worker :
  `setrlimit`/`prlimit64` réautorisés (abaissement des limites seulement) ; tmpfs `/tmp` de 160 Mio
  en Docker pour la réception des fichiers.
- Gestionnaires de tâches : reçoivent un `JobContext` (base, horloge, paramètres, clés du worker).
- Image Docker d'exécution minimale construite depuis `scratch` (ADR-0009, amendement 2) : plus de
  shell ni de gestionnaire de paquets, seuls les paquets Debian nécessaires, inventoriés pour le scan.
- CodeQL : permission `actions: read` (dépôt privé).
- ADR-0011 : 28 exceptions temporaires au scan d'image (CVE sans correctif publié dans glibc,
  libgcc, OpenSSL et Python 3.15.3), liées à la version exacte des paquets, expirant le 2027-01-18 ;
  contrôle automatique des dates (`scripts/check_scan_exceptions.py`). Module `bz2` retiré de l'image.
- ADR-0011, amendement 1 (accepté le 2026-12-28) : exception temporaire pour CVE-2026-120664 (OpenSSL, sans correctif
  Debian), avec analyse d'exposition, expirant le 2027-01-18.
- Redirections limitées aux chemins locaux (constat CodeQL, CWE-601).
- Actions GitHub et hooks pre-commit épinglés par SHA et mis à jour ; uv épinglé ; lockfile obligatoire en CI.
- Hook anti-données réelles : détection des adresses IPv6 hors plage de documentation.

### Corrigé
- Test d'intégration des conversions : tâche ciblée par son identifiant ; une requête sans tri faisait échouer la CI au hasard.
- Conversion vers PAN-OS et FortiOS : noms en double ou refusés par le format cible, qui pouvaient donner une destination fausse ou une configuration illisible ; version d'un autre constructeur reprise comme version PAN-OS ; groupes mêlant IPv4 et IPv6 vers FortiOS.
- Renderer FortiOS : un document sans administration produisait une sauvegarde que l'import ne reconnaissait plus.
- Parseur Check Point : un objet placé à côté de « Any » dans une colonne était tenu pour cité, marque perdue à l'aller-retour. Trouvé par les tests de mutation.
- Équivalence NIR : le tri des listes d'extensions dépendait de l'ordre des clés, ce qui pouvait déclarer différents deux documents identiques.
- Parseur PAN-OS : un routeur virtuel sans route lue disparaissait sans être signalé (et son doublon à l'aller-retour) ; il est désormais conservé comme bloc non analysé. Trouvé par les tests de mutation.
- Guide de déploiement en lab : sauvegarde par `docker compose exec` sans l'option `-T`, qui pouvait corrompre le fichier binaire produit par `pg_dump`.
- Connexion impossible depuis un navigateur (« Origine refusée. ») : `Referrer-Policy: no-referrer` fait envoyer `Origin: null` sur les POST de formulaire, que le contrôle d'origine refuse. Politique passée à `same-origin` ; message 403 désormais servi en UTF-8.
- Lab Docker : la configuration nginx n'était pas versionnée (motif `*.conf` de `.gitignore`), d'où l'échec du montage au démarrage. Fichier renommé `deploy/nginx/fwaudit.nginx`, test vérifiant que chaque fichier monté par Compose existe et est versionné.
- `pip-audit --strict` en CI échouait sur le paquet local : l'audit porte désormais sur l'ensemble figé par `uv.lock`.
- Suppression de `src/__init__.py`, incompatible avec le layout `src/`.
