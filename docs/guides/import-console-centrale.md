# Importer l'export d'une console centrale

Ce guide décrit l'import d'une configuration provenant d'une console de management centralisée.
L'application ne se connecte **jamais** à la console (fonctionnement hors ligne, contrainte C5) :
l'opérateur exporte la configuration depuis la console, puis téléverse le fichier comme une
configuration de pare-feu.

| Console | Disponible | Décision |
|---|---|---|
| Palo Alto Panorama | phase 5.1 | ADR-0015 |
| Fortinet FortiManager | phase 5.2 | ADR-0016 |
| Check Point (serveur de management, multi-domaine) | phase 5.3 | ADR-0017 |
| Cisco FMC | sous-phase 5.4 (prévue) | — |

## Panorama

### Exporter
Exportez la configuration de Panorama au format XML : l'instantané de configuration en cours ou un
instantané nommé. Dans les versions récentes, l'export se fait depuis l'onglet **Panorama**, menu
**Setup > Operations** ; l'intitulé exact varie selon la version de Panorama (à vérifier sur la
vôtre). Le fichier commence par `<config version="…">`.

Le fichier contient les secrets de la configuration (empreintes de mots de passe, communautés
SNMP…). Ils sont remplacés par une empreinte non réversible dès l'analyse, avant tout stockage du
NIR ; le fichier d'origine est conservé chiffré.

### Ce que produit l'import
- Un équipement **Panorama**, audité pour sa propre administration (comptes, bannière, réglages
  système).
- Un équipement par **pare-feu géré**, c'est-à-dire par numéro de série membre d'un device group,
  avec un contexte par vsys. Son nom est le nom d'hôte défini par ses templates, à défaut son
  numéro de série.
- Pour chaque vsys, la **politique effective** : pré-règles de `shared`, des device groups de la
  racine vers la feuille, puis post-règles en sens inverse. Les règles ciblant d'autres pare-feu
  en sont retirées.
- Les zones, interfaces, routes et paramètres d'administration issus de la **pile de templates**
  du pare-feu, variables résolues.

### Limites à connaître
- Les **règles locales** des pare-feu ne figurent pas dans l'export Panorama : l'audit porte sur
  la politique que Panorama pousse. Le rapport d'analyse le rappelle pour chaque vsys.
- L'**export natif** (configuration régénérée) n'est pas disponible pour un import Panorama.
- Un device group sans pare-feu géré, un template inutilisé, une règle qui ne cible aucun
  pare-feu de l'export : conservés tels quels, signalés au rapport, non audités.
- Un objet hérité de Panorama n'est pas signalé « inutilisé » pour un pare-feu donné.
- Le réglage Panorama donnant la priorité aux objets des device groups ancêtres n'est pas lu :
  la résolution suit la règle par défaut (le device group le plus bas l'emporte).

Les points de structure à confirmer sur un export réel sont listés dans l'ADR-0015 (« Points à
vérifier »). Ne commitez jamais un export réel : les jeux d'essai sont synthétiques
(`tests/fixtures/synthetic/`).

## FortiManager

### Exporter
FortiManager n'est pas lu en tant que tel : l'import porte sur la **révision de configuration de
chaque équipement géré**, c'est-à-dire la configuration réellement installée sur le FortiGate.
Téléchargez-la depuis l'historique des révisions de l'équipement (dans les versions récentes :
**Device Manager**, sélection de l'équipement, **Revision History**, puis téléchargement ;
l'intitulé exact varie selon la version, à vérifier sur la vôtre). Le fichier est une sauvegarde
FortiOS en texte, qui commence par `#config-version=`. Une sauvegarde prise directement sur le
FortiGate (**sans chiffrement**) convient aussi.

Les secrets (`ENC …`, clés pré-partagées, communautés SNMP…) sont remplacés par une empreinte non
réversible dès l'analyse ; le fichier d'origine est conservé chiffré.

### Ce que produit l'import
- Un équipement par fichier, avec un contexte par VDOM (un seul contexte `root` sans VDOM).
- Pour chaque VDOM : objets, politique (refus implicite final), NAT (VIP `static-nat` et NAT de
  règle), routes statiques ; l'administration globale (comptes, NTP, SNMP, syslog, bannière).
- Si l'équipement déclare une gestion centrale (`config system central-management`,
  `set type fortimanager`), le rapport d'analyse le signale : les corrections devront être
  appliquées depuis FortiManager pour ne pas être écrasées.
- L'export natif régénère une sauvegarde FortiOS (aller-retour vérifié sur les jeux d'essai).

### Limites à connaître
- Un **ADOM** complet ou un paquet de politique non installé ne sont pas importés : un fichier par
  équipement.
- Les VIP autres que `static-nat`, le VPN, le routage dynamique et la haute disponibilité sont
  conservés tels quels, sans être audités.
- Les points à confirmer sur une sauvegarde réelle sont listés dans l'ADR-0016 (« Points à
  vérifier »).

## Check Point

### Exporter
Deux fichiers distincts, à importer séparément :

- **La politique**, depuis le serveur de management. L'outil d'export de paquet de politique de
  Check Point, livré avec le serveur, produit une archive `.tar.gz` : téléversez-la telle quelle. Sur
  un serveur multi-domaine, faites un export par domaine. Son emplacement et ses options varient
  selon la version (à vérifier sur la vôtre).
- **Le système Gaia** de chaque serveur ou passerelle : dans clish, la commande `show configuration`
  affiche toute la configuration ; enregistrez-la dans un fichier texte.

Un JSON composé à partir de réponses de la Management API (couches, NAT, objets, paquets,
passerelles) est aussi accepté.

Les secrets (mots de passe, empreintes, clés, communautés SNMP) sont remplacés par une empreinte non
réversible dès la lecture ; le fichier d'origine est conservé chiffré.

### Ce que produit l'import
- Un équipement par **passerelle** ou cluster, avec la politique qui lui est installée : règles
  d'autres passerelles écartées (« Install On »), couches en ligne mises à plat, couche globale et
  règles du domaine réunies, NAT.
- Un équipement par **paquet** qu'aucune passerelle de l'export ne reçoit.
- Un équipement **serveur de management**, avec un contexte par domaine : objets, règles et couches
  qu'aucune politique n'utilise.
- Pour un fichier Gaia : interfaces, routes statiques, comptes, NTP, SNMP, syslog, RADIUS et TACACS+,
  bannière, délai d'inactivité.

### Limites à connaître
- Les **règles implicites** des propriétés globales ne sont pas dans l'export : elles ne sont pas
  auditées, et le rapport le rappelle.
- L'**export natif** d'une politique est un JSON destiné à la revue et à la comparaison. Il ne se
  charge pas tel quel sur un serveur de management.
- Une couche ou une couche en ligne absente du fichier est signalée comme point **bloquant**.
- VPN, Threat Prevention, HTTPS Inspection et QoS sont conservés tels quels, sans être audités.
- Les points à confirmer sur un export réel sont listés dans l'ADR-0017 (« Points à vérifier »).
