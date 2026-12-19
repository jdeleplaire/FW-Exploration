# ADR-0007 — Tâches longues et ingestion de logs volumineux

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
- Parsing de grosses configurations, génération de rapports, import de logs : traitements longs, à
  sortir des requêtes web.
- **Q13 : plus de 100 Go de logs par jour.** Ordre de grandeur : à environ 300 octets par ligne, plus
  de 330 millions d'événements par jour, soit environ 4 000 événements par seconde en moyenne, avec
  des pointes, et des imports de fichiers de plusieurs dizaines de gigaoctets d'un coup.
- Stocker ces événements ligne à ligne dans PostgreSQL représenterait plus de 100 Go par jour, index
  compris davantage, soit plusieurs téraoctets pour 30 jours de rétention : inadapté à l'usage
  (analyse d'utilisation des règles, et non SIEM).
- Contrainte « Python uniquement » (C1) : pas de moteur d'ingestion externe.

## Décision

### 1. File de tâches interne sur PostgreSQL
- Table `jobs` (type, paramètres JSON validés, état, tentatives, échéance, verrou, progression,
  périmètre, demandeur). Les workers prennent les tâches avec
  `SELECT … FOR UPDATE SKIP LOCKED`, sont réveillés par `LISTEN/NOTIFY`, avec une interrogation de
  secours périodique.
- Délai maximal par type de tâche, reprise après arrêt brutal (verrou expiré), journal d'audit de la
  création et du résultat.
- Le worker lance les traitements sur données importées dans des **sous-processus isolés**
  (ADR-0008).

### 2. Ingestion des logs : en flux et agrégée
- Le fichier téléversé est écrit sur disque (stockage applicatif), jamais chargé en mémoire, puis lu
  **en flux** (lecture par blocs, décompression en flux si nécessaire : gzip et zstd de la
  bibliothèque standard).
- Chaque ligne est analysée par le parseur de logs du constructeur, puis normalisée dans le schéma
  neutre de log (horodatage, équipement, règle, zones, adresses, ports, protocole, application,
  action, octets, sessions).
- **Agrégation en mémoire bornée** par fenêtre (par exemple une heure) et par clé
  `(configuration, règle, action, source /32 ou /128, destination, protocole, port de destination,
  application)`. Les compteurs (sessions, octets, premier et dernier vu) sont écrits par `COPY` dans
  des tables **partitionnées par jour** (partitionnement déclaratif PostgreSQL).
- Si le nombre de clés distinctes d'une fenêtre dépasse un seuil, la clé est **généralisée**
  (source agrégée en /24 ou /64, puis « toute source ») : la mémoire reste bornée et la
  généralisation est tracée dans le résultat de l'import.
- Les logs **bruts ne sont pas stockés en base**. Le fichier d'origine est conservé en option, sur
  disque, compressé, avec sa propre rétention, ou supprimé après import (choix de l'administrateur).
- Rétention : purge par suppression de partitions entières (`DROP` / `DETACH`), immédiate et sans
  fragmentation.
- Parallélisme : un fichier volumineux est découpé en segments aux frontières de lignes et traité par
  plusieurs processus ; les agrégats partiels sont fusionnés.

### 3. Analyses
Compteurs d'utilisation par règle, règles jamais vues sur la période, flux réellement observés pour
une règle trop large (aide à la restriction), principaux refus : calculés sur les agrégats.

### 4. Performance à démontrer
Objectif indicatif, à valider par un banc d'essai synthétique dès la phase des logs PAN-OS : au
moins 50 000 lignes par seconde avec 4 cœurs, soit 100 Go traités en moins de 2 heures. Si
l'objectif n'est pas atteint en Python pur, les options (optimisation du parseur, plus de processus,
échantillonnage documenté) seront soumises par ADR ; aucune bibliothèque native ne sera ajoutée sans
validation.

## Options écartées
- **Celery ou RQ avec Redis** : un service de plus à durcir, mettre à jour et sauvegarder.
- **Procrastinate** : file sur PostgreSQL de qualité, mais une dépendance de plus pour un besoin
  simple.
- **Stockage brut dans PostgreSQL ou ajout de TimescaleDB, ClickHouse, OpenSearch** : volume
  inadapté ou composant supplémentaire hors Python.

## Conséquences
- (+) Aucun nouveau service ; volume en base proportionnel à la diversité des flux et non au nombre
  d'événements.
- (−) Les événements individuels ne sont pas consultables dans l'application : ce n'est pas un SIEM,
  ce qui est cohérent avec le besoin exprimé.
- (−) La généralisation sous forte cardinalité réduit la précision (tracée et visible).
