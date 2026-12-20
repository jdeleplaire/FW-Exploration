# ADR-0013 — Moteur d'audit déclaratif : règles YAML sur des faits calculés depuis le NIR

- **Statut :** proposé (phase 4, en attente de validation)
- **Date :** 2026-12-20
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La phase 4 livre l'audit : un moteur de règles, un premier pack ANSSI, un pack du constructeur de la
phase 3 (PAN-OS) et des rapports. Le §9 du prompt maître impose des règles :
- déclaratives, en YAML validé par un schéma ;
- exécutées sur le NIR, jamais sur la syntaxe native, sauf contrôle marqué `vendor_specific` ;
- décrites au minimum par : identifiant, titre, description, référentiel, référence (document et
  section), sévérité, constructeurs et versions, condition, remédiation par constructeur, faux
  positifs connus.

Autres contraintes :
- architecture hexagonale : `audit/` ne dépend ni de la base ni du web ;
- §12 : ne jamais inventer une référence (`reference_a_verifier: true` en cas de doute) ;
- §9 : ne jamais recopier le contenu d'un référentiel sous licence ;
- C2 : minimiser les dépendances ;
- C5 : aucun appel réseau.

## Options envisagées
1. **Conditions en Python** (une fonction par règle) : expressif, mais ce n'est plus déclaratif.
   Un pack devient du code exécutable, incompatible avec une mise à jour hors ligne des packs
   par des non-développeurs. Écartée.
2. **Langage d'expressions** (chaînes évaluées, de type CEL ou JMESPath sur le NIR sérialisé) :
   - il faut une dépendance ou un interpréteur maison ;
   - une règle peut alors lire n'importe quel champ, y compris une extension constructeur, sans
     que rien ne le signale ;
   - les erreurs n'apparaissent qu'à l'exécution.

   Écartée.
3. **Arbre booléen de comparaisons sur un catalogue fermé de faits typés** : chaque sujet expose
   des faits calculés depuis le NIR ; une règle combine des comparaisons (`all`, `any`, `not`).
   Une faute de frappe est refusée au chargement. Retenue.

## Décision
Option 3.

### Format
- **Un pack par répertoire** `rules/<pack>/` :
  - un manifeste `pack.yaml` : identifiant égal au nom du répertoire, version sémantique,
    référentiel, versions majeures du NIR prises en charge ;
  - un fichier YAML par règle.
- **Lecture** : `yaml.safe_load` uniquement, ce qu'un test d'architecture vérifie ; fichier de
  64 Kio au plus ; 500 règles au plus par pack.
- **Validation par un schéma Pydantic** (`audit/rules.py`) : champs inconnus refusés,
  identifiant `^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$`, exactement un opérateur par comparaison,
  profondeur de condition bornée (8).
- **Contrôles de cohérence** (`audit/loader.py`), dont les erreurs sont toutes rapportées
  ensemble :
  - fait connu du sujet ;
  - opérateur compatible avec le type du fait ;
  - fait `extensions` réservé aux règles `vendor_specific` ;
  - services valides ;
  - référentiel de la règle égal à celui du pack ;
  - constructeurs connus ;
  - identifiants uniques, dans le pack et entre packs.
- **Un pack invalide est refusé en entier.**

### Faits (`audit/facts.py`)
- **Huit sujets** : `security_rule`, `rulebase`, `context`, `admin_access`, `admin_service`,
  `local_account`, `address_object`, `service_object`.
- **Six types** : booléen, entier, texte, liste de textes, ensemble de services, extensions.
  Chaque type n'admet que ses opérateurs.
- **Prudence.** `None` signifie « inconnu ». Toute comparaison sur un fait inconnu est fausse, sauf
  `empty`. Mieux vaut un constat manqué, signalé dans la couverture du rapport, qu'un constat faux.
  Valent `None` :
  - les services `application-default` (sémantique approchée) ;
  - le masquage au-delà de 3 000 règles actives ;
  - les faits que le parseur ne modélise pas (AAA et syslog pour PAN-OS) ;
  - l'administration globale dans les vsys secondaires PAN-OS.
- **Masquage.** Les opérations d'ensembles exactes du NIR (`AddressSet`, `ServiceSet`) comparent
  zones, adresses, services, applications et utilisateurs. Une négation ou une plage horaire
  différente ne permet aucune conclusion.
- **Connaissance des extensions constructeur.** Elle est confinée à `audit/vendor_hints.py`, qui
  traduit les extensions `paloalto.*` en notions neutres (origine d'un objet, services approchés,
  contexte sans administration globale) : les règles restent neutres.

### Moteur (`audit/engine.py`)
- **Fonction pure** `evaluate(document, packs, now)`.
- **Applicabilité.** Une règle s'applique aux équipements de ses constructeurs (`any` : tous).
- **Erreurs isolées.** Une erreur d'évaluation est capturée par règle : la règle est marquée en
  erreur dans le bilan, et l'audit continue.
- **Messages.** `{name}`, `{context}`, `{device}` et les faits texte ou entiers sont substitués en
  une seule passe, jamais par `str.format`.
- **Résultat.** Un `AuditResult` Pydantic, stocké en JSON et revalidé à chaque lecture :
  constats triés par sévérité, bilan par règle (applicable, nombre de constats, erreur, référence
  à vérifier) et notes de couverture.

### Exécution
- **Table et tâche.** Table `audit_runs` (migration 0003, suppression en cascade avec l'import).
  La tâche `audit.run` est exécutée par le worker, sans sous-processus : le NIR a été validé à
  l'import et l'analyse est bornée.
- **Permissions** :
  - `audit.run` pour lancer un audit ;
  - `config.view` pour le consulter ;
  - `report.export` pour télécharger un rapport ;

  chacune sur le périmètre de l'import, avec journalisation.

## Conséquences
- **Positives** :
  - packs mis à jour sans code ;
  - fautes détectées au chargement ;
  - règles indépendantes du constructeur ;
  - moteur testable sans base (100 % de couverture).
- **Négatives** :
  - expressivité limitée au catalogue de faits : un nouveau contrôle peut exiger un nouveau fait,
    donc du code et une version du moteur ;
  - l'analyse de masquage reste quadratique, d'où le plafond de 3 000 règles par base.
- **Révision** si un contrôle utile ne s'exprime pas avec des faits (corrélation entre sujets,
  par exemple) : on ajoutera alors un sujet composé plutôt qu'un langage d'expressions.
