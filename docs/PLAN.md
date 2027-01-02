# Plan de la refonte

Règles permanentes : `CLAUDE.md`. Menaces : `docs/securite/modele-menaces.md`.

## Avancement
| Phase | Contenu | État |
|---|---|---|
| 0 | État du dépôt, architecture, menaces, dépendances | validée (2027-01-01) |
| 1 | Socle : nettoyage, conteneur, authentification, rôles, projets, CI de sécurité | validée (2027-01-01) |
| 2 | Parseurs et modèle neutre | validée (2027-01-01) |
| 3 | Onglets Sécurité et Système, recherche, filtres | validée (2027-01-01) |
| 4 | Moteur d'audit, score, suivi des constats | validée (2027-01-01) |
| 5 | Édition et commandes set | validée (2027-01-01) |
| 6 | Rapports et exports | validée (2027-01-01) |
| 7 | Paquet hors ligne et guides | validée (2027-01-01) ; livraison bloquée par CVE-2026-120664 et CVE-2026-159452 (§ 6) |
| 8 | Panorama et tous ses pare-feu : export groupé, arborescence, audit par héritage, scores par niveau | validée (2027-01-02) ; à confirmer sur un export réel (§ 6) |
| 9 | Traitement des constats sur un seul écran : liste, correction de la règle, suivi, constat suivant | terminée (2027-01-02), à valider |

## 1. État du dépôt avant la refonte
37 500 lignes de code et 13 400 de tests. Base saine : typage strict, 99 % de couverture, parseurs PAN-OS et
Panorama éprouvés. Écarts avec la nouvelle mission :

| Sujet | Aujourd'hui | Cible |
|---|---|---|
| Image | Debian 13 : 5 CVE hautes sans correctif sous exception ; CI rouge depuis le 2026-12-31 (`CVE-2026-72896`, haute) | Alpine |
| Sous-processus | `imports/sandbox.py` en lance un par import | aucun |
| Base | PostgreSQL | SQLite |
| TLS | nginx, avec 4 capacités Linux | dans l'application, `cap_drop: ALL` |
| Rôles | 5 rôles, arbre client > site > projet, administrateur sans accès aux données | 3 rôles, par projet, administrateur sur tout |
| Règles PAN-OS | ni catégorie d'URL, ni contenu des profils, ni listes d'URL, ni règles par défaut affichées | à ajouter |
| Système PAN-OS | interfaces, zones, routes statiques, administration | HA, VPN, routage dynamique à ajouter |
| Masquage | par une seule règle ; négation : non signalée | cas douteux « indéterminé » |
| Résultats d'audit | constats seulement | quatre états, score |

### À garder
| Élément | Usage |
|---|---|
| `core/`, `auth/` (Argon2id, TOTP, verrouillage, sessions) | tel quel, rôles à simplifier |
| `model/`, `parsers/{base,registry,paloalto,panorama,archive}`, `vendors/paloalto.py` | socle de la phase 2 ; `archive.py` servira au tech-support |
| `audit/`, `rules/{anssi,paloalto}` | moteur déclaratif, à étendre en phase 4 |
| `reports/`, `web/`, `api/` (santé, identité), `cli/`, `imports/` | à adapter |
| `renderers/paloalto` | jusqu'à la phase 5 : son aller-retour prouve que le parseur ne perd rien |
| Hooks, `.gitignore`, CI, `scripts/check_*` | inchangés ou renforcés |

### Supprimé en phase 1, accord du 2027-01-01 (environ 22 000 lignes de code et 6 000 de tests)
| Lot | Éléments |
|---|---|
| S1 autres constructeurs | `parsers/{checkpoint,cisco,fortinet,juniper}`, `vendors/{checkpoint*,cisco,fortinet*,juniper,provenance}.py`, `renderers/{checkpoint,cisco,fortinet,juniper}`, `rules/{checkpoint,cisco,fortinet,juniper}`, leurs tests et fixtures |
| S2 conversion | `conversion/`, `conversion_runs/`, `renderers/foreign.py`, routes, pages, rapports et tests associés |
| S3 paquets vides | `hardening/`, `logs/`, `updates/` |
| S4 déploiement | `deploy/nginx`, `deploy/systemd`, `deploy/docker/{build-rootfs.sh,grype.yaml}`, `scripts/check_scan_exceptions.py`, migrations PostgreSQL 0001 à 0004 (remplacées par une migration SQLite) |
| S5 documents | `docs/prompts`, `docs/phase0`, `docs/adr`, `docs/nir`, `docs/guides` (réécrits en phase 7) |

Tout reste dans l'historique Git (`main`, `f07f0f7`). Les données d'une installation PostgreSQL existante ne
sont **pas** reprises : les configurations sont à réimporter.

## 2. Architecture
```
Navigateur ──TLS 8443──► [web]    FastAPI, Jinja2, HTMX local
                           │      volume /data : fwaudit.db (SQLite WAL), fichiers sources chiffrés
                         [worker] même image, sans réseau : import, analyse
```
Import : fichier ► chiffrement et dépôt ► tâche ► parseur constructeur ► modèle neutre ► tables SQLite.

- Deux conteneurs d'une même image, **un seul processus chacun**, aucun processus enfant.
- Original immuable. Copie de travail = suite d'opérations rejouables : historique, annulation et diff en
  découlent.
- Le modèle neutre est aussi indexé en lignes (règles, objets, références) pour filtrer, chercher et paginer
  côté serveur.

| N° | Décision | Raison |
|---|---|---|
| D1 | Image finale Alpine 3.25, Python 3.15, sans pip ni setuptools ni BusyBox | seule base mesurée sans CVE haute non corrigée (§ 4) |
| D2 | Worker dans un conteneur séparé, `network_mode: none`, limites mémoire, CPU et PID | remplace le sous-processus : un import hostile n'atteint pas l'interface |
| D3 | Parseur borné par taille, profondeur, nombre d'éléments et délai vérifié pendant la lecture ; une tâche interrompue passe en échec, sans nouvel essai | sans processus enfant à tuer, le redémarrage du conteneur est le dernier recours |
| D4 | TLS par uvicorn, certificat en secret | un composant de moins ; un proxy de l'entreprise reste possible devant |
| D5 | SQLAlchemy et Alembic conservés | code et tests réutilisés |
| D6 | TOTP obligatoire conservé | déjà écrit ; le retirer affaiblirait l'accès |
| D7 | PDF par le générateur interne, sans dépendance | `reportlab` et `fpdf2` imposent Pillow, qui a une CVE sans correctif (§ 4) ; mise en page sobre, sans image |
| D8 | Seuil bloquant : toute CVE haute ou critique, sans exception possible. Moyennes et basses : publiées dans le rapport SSI, non bloquantes | applique la mission ; aujourd'hui tout niveau bloque, mais avec 29 exceptions |
| D9 | Grype reste le scanner de la CI, `pip-audit` celui des bibliothèques | déjà en place, empreinte vérifiée |
| D10 | Interface de parseur et modèle neutre conservés, seul Palo Alto enregistré | interface prête, sans code pour d'autres constructeurs |
| D11 | Chaque élément porte son origine (`Origin` : prédéfini, partagé, device group, template, équipement, vsys) ; une valeur d'origine différente porte la sienne | affichage de l'origine demandé ; une seule notion pour pare-feu et Panorama |
| D12 | Ce qui est connu mais non typé est gardé valeur par valeur en « section » (point d'information) ; le reste est un bloc « non reconnu » (avertissement) | rien n'est ignoré, et l'inconnu se distingue du simplement non interprété |
| D13 | Un critère de règle non interprété est listé dans la règle (`unmodeled`) ; sa couverture devient indéterminée | pas de faux « masquée » |
| D14 | L'index SQLite (migration 0002) dérive du document JSON, seule source de vérité | reconstructible ; filtres, recherche et pagination côté serveur |
| D15 | Archive lue en flux par le worker ; l'interface n'en vérifie que la signature | aucune décompression côté web |
| D16 | Logique à trois valeurs (vrai, faux, inconnu) du fait jusqu'au score ; un contrôle a deux conditions, « concerné » et « non conforme » | les quatre résultats demandés, sans cas particulier par contrôle |
| D17 | Suivi rattaché au projet, au contrôle et à l'identifiant déterministe de l'élément (migration 0004) | il survit à une nouvelle analyse et à un nouvel import ; un élément renommé repart « à traiter » |
| D18 | Une copie de travail, commune à l'équipe, par configuration : ligne d'import rattachée à l'original, index recopié, journal des modifications (migration 0005) | onglets, recherche, analyse et droits servent sans code propre à la copie ; l'original n'est jamais écrit |
| D19 | Une modification porte sur la règle décrite par des noms, pas par des identifiants | une règle Panorama se modifie dans tous les pare-feu qui la portent ; même forme pour l'écran, les différences et les commandes |
| D20 | Les commandes naissent de la différence nette entre original et copie ; le retour arrière est la même fonction, états échangés | aucun état intermédiaire ; les deux sens sont prouvés par un équipement simulé en test |
| D21 | Un seul contenu de rapport, en blocs, mis en forme pour PDF, Word et HTML ; un seul plan d'action pour Excel et CSV | mêmes chiffres et mêmes réserves partout |
| D22 | Rapports produits à la demande par l'interface, un à la fois, après la fin de la transaction, et jamais enregistrés | quelques secondes au plus : une tâche du worker et un stockage n'apporteraient rien |
| D23 | Sauvegarde par l'application (`backup`, `restore`), chiffrée par une clé dérivée de la clé maîtresse, services en marche | copie cohérente sans outil externe ; un fichier volé est illisible |
| D24 | Signature ECDSA P-384 avec `openssl`, faite à la main hors ligne ; la CI ne détient aucune clé | `openssl` est déjà sur les serveurs, et un dépôt compromis ne peut pas signer |
| D25 | La CI exécute les commandes des guides, sur un Docker vide et sans réseau ; elle ne publie le paquet que si le scan est conforme | un guide faux ou une image vulnérable bloquent la livraison |
| D26 | Réseau de `web` sans traduction d'adresse | coupe la sortie vers internet sans fermer le port publié |
| D27 | Podman rootless à côté de Docker, par services Quadlet, sans Compose | aucun démon ni droit root ; `podman-compose` refuse notre fichier, et Podman ignore l'option de D26 : réseau `Internal` à la place |
| D28 | Script de déploiement Podman en bash, livré dans le paquet signé | relançable, sauvegarde d'abord, signature exigée sauf option d'essai ; pas de retour arrière automatique, qui effacerait des données |
| D29 | Image constructible avec Podman seul ; Docker devient facultatif | un poste ou serveur sans Docker ne doit pas en installer un pour construire ; la publication par la CI reste faite avec Docker |
| D30 | Export groupé de Panorama : chaque pare-feu est audité sur sa configuration complète (règles et réglages poussés, puis les siens), dans l'ordre réel | demande du 2027-01-02 ; l'export de Panorama fait foi, la copie poussée présente dans un fichier de pare-feu est mise de côté et signalée |
| D31 | Un constat hérité est rattaché une seule fois au niveau qui le définit (`audit/levels.py`, migration 0006) ; chaque niveau a un score propre et un score avec héritage | on corrige là où la règle est écrite ; le suivi porte sur cette définition |
| D32 | Masquage, redondance ou non-usage valable pour une partie seulement des pare-feu : rattaché au device group où il se produit, sans correctif automatique | supprimer la règle à son niveau la retirerait aux pare-feu où elle sert |
| D33 | Score moyen : moyenne simple des pare-feu, console exclue | demande du 2027-01-02 ; un petit site compte autant qu'un grand |

## 3. Dépendances proposées
Versions résolues le 2027-01-01 avec empreintes, roues précompilées uniquement (Python 3.15, musl).

| Composant | Version | Licence | Justification |
|---|---|---|---|
| fastapi | 0.170.9 | MIT | cadre web imposé |
| uvicorn | 0.58.0 | BSD-3 | serveur HTTP et TLS, sans extra |
| python-multipart | 0.0.37 | Apache-2.0 | téléversement et formulaires |
| jinja2 | 3.1.6 | BSD-3 | gabarits imposés |
| pydantic | 2.14.4 | MIT | validation, exigé par FastAPI |
| sqlalchemy | 2.1.10 | MIT | accès SQLite paramétré |
| alembic | 1.20.1 | MIT | migrations lors des mises à jour hors ligne |
| cryptography | 51.0.1 | Apache-2.0 ou BSD-3 | AES-GCM et Argon2id, sans `argon2-cffi` |
| lxml | 6.2.1 | BSD-3 | XML durci ; exigé par python-docx |
| pyyaml | 6.0.5 | MIT | contrôles d'audit déclaratifs (`safe_load`) |
| python-docx | 1.2.0 | MIT | Word, installé en phase 6 ; dernière version de juin 2025, à surveiller |
| xlsxwriter | 3.3.8 | BSD-2 | Excel, installé en phase 6, sans dépendance, employé en mémoire ; `openpyxl` écarté (dernière version de 2024) |
| htmx (fichier local) | 2.0.11 | 0BSD | embarqué en phase 3. Imposé ; empreinte vérifiée, aucun avis npm, scanné en CI par son propre SBOM |

Indirectes : annotated-doc, annotated-types, anyio, cffi, click, h11, idna, mako, markupsafe,
opentelemetry-api, pycparser, pydantic-core, starlette, typing-extensions, typing-inspection.
`opentelemetry-api` vient de FastAPI : sans SDK, il n'émet rien ; la CI refuse la présence du SDK.
Retirées : psycopg, psycopg-binary, psycopg-pool.
Construction seulement : `hatchling` (déjà utilisé, désormais verrouillé dans `uv.lock`) et `uv` (`deploy/docker/uv.txt`).

## 4. Scans du 2027-01-01
| Cible | Outil | Haute / critique | Remarque |
|---|---|---|---|
| `python:3.15-slim-trixie` (`sha256:0f67aa50…`) | Trivy 0.77.0, base du 2026-12-31 | 54 / 0 | surtout sans correctif Debian |
| `python:3.15-alpine` (`sha256:13776e2c…`) | idem | 7 / 0 | **toutes corrigées** : BusyBox, sqlite-libs, setuptools |
| 27 bibliothèques du § 3 | pip-audit | 0 | aucune CVE connue, tout niveau |
| les mêmes avec `reportlab` | pip-audit | — | Pillow 13.0.0 : `CVE-2026-137940`, sans correctif, gravité non publiée dans l'avis lu |

Reste à prouver en phase 1, sur l'image construite : présence des correctifs dans les dépôts Alpine, CVE propres
à l'interpréteur Python (Trivy ne les voit pas ; Grype en relevait 8, moyennes ou moins), démarrage sous musl.

## 5. Exploitation (pour la SSI et l'EDR)
| Élément | web | worker |
|---|---|---|
| Processus | un : `python … fwaudit serve` | un : `python … fwaudit worker` |
| Enfants | aucun ; Docker lance la sonde `fwaudit healthcheck` toutes les 60 s | aucun |
| Port | 8443/TCP (TLS 1.2 et 1.3), sur `127.0.0.1` par défaut | aucun réseau |
| Volume | `/data` : `fwaudit.db`, `-wal`, `-shm` | idem |
| Secrets | clé maîtresse, certificat et clé TLS | clé maîtresse |
| Écriture | `/data`, et `/tmp` en mémoire, `noexec` | idem |

Utilisateur 10001, racine en lecture seule, aucune capacité. Empreinte de l'image, SBOM, licences et scan daté :
artefact `dossier-ssi-image` de la CI « Security ».

Choix faits en phase 1 :
- SQLite : chaque transaction prend le verrou d'écriture dès son début, donc transactions courtes ; le worker n'en
  garde aucune pendant une analyse. Le serveur admet 100 requêtes à la fois et garde des threads en réserve.
- Sources chiffrées stockées dans la base plutôt qu'en fichiers : une seule sauvegarde, cohérente.
- Limitation par adresse en mémoire (30 échecs en 10 min) : large, car un relais ou Docker rootless partage l'adresse.
- Pas de log d'accès HTTP : une recherche figure dans l'URL. Le journal d'audit trace les actions.
- Paquets Alpine non figés par version (un dépôt Alpine ne garde que la dernière) : signés, inventoriés dans le SBOM.
- Lecteur : consultation et rapports ; l'export de la configuration est réservé à l'auditeur.

Choix faits en phase 2 :
- Ordre d'évaluation : pré-règles partagées puis device groups, règles locales, post-règles dans l'ordre inverse,
  règles par défaut. Ces dernières sont affichées mais exclues des contrôles.
- Tech-support : configuration fusionnée (`.merged-running-config.xml`) si elle est présente, sinon
  `running-config.xml` ; compteurs lus dans `show rule-hit-count`, sinon « usage indéterminé ». Liens jamais suivis.
- Limites d'archive configurables : `max_archive_mb`, `max_archive_files`, `max_archive_ratio`.
- Configuration fusionnée ou archive : pas d'export natif, il mélangerait règles locales et poussées.
- Les imports antérieurs à la phase 2 n'ont ni origines ni index : à réimporter.
- Mesure : 10 000 règles et 20 000 objets analysés en 3,4 s, 360 Mo de mémoire, requêtes sous 5 ms.

Choix faits en phase 3 :
- Onglets par configuration (`/imports/{n}/security`, `/system`) ; la page du projet ouvre la dernière analysée.
  Édition des règles : phase 5.
- Vues et colonnes déclaratives (`explore/views.py`) ; un test vérifie que chaque élément figure dans une vue.
- Pages complètes, utilisables sans JavaScript ; HTMX remplace seulement le tableau. CSP : `script-src 'self'`,
  sans `eval` ni code en ligne ; aucune page gardée dans le stockage du navigateur.
- Filtres et recherche en SQL, 100 lignes par page. Une adresse est cherchée à travers les groupes ; les règles
  « any » ne sont pas listées, l'aide le dit. Le filtre « any » d'une colonne les donne.
- Filtres enregistrés : par utilisateur et par vue, communs à ses projets, revalidés à chaque usage (migration 0003).
- Mesure : 10 000 règles et 20 000 objets, toute recherche ou tout filtre sous 0,2 s. Chaque requête tenant le
  verrou de la base, un test échoue si l'une dépasse 3 s.

Choix faits en phase 4 :
- Masquage dans l'ordre du contexte entier, sur toutes les dimensions demandées, par une règle ou par la réunion de
  règles qui ne diffèrent que par les sources, les destinations ou les services. Une réunion sur plusieurs critères
  à la fois n'est pas cherchée, et la limite est écrite dans le contrôle. Règles par défaut non jugées.
- Indéterminé, par exemple : nom de domaine contre adresse, groupes d'utilisateurs ou catégories d'URL différents,
  filtre d'applications, `application-default` contre ports explicites, critère non interprété.
- Masquée (action contraire) et redondante (même action) sont deux contrôles. Bornes : 30 000 règles actives par
  contexte, 500 comparaisons exactes par règle ; au-delà, indéterminé et signalé.
- Objet inutilisé ou en double : jugé seulement s'il appartient à l'équipement ; un objet hérité de Panorama ne l'est pas.
- Score par contrôle, non par constat, arrondi vers le bas. Un contrôle ne sort du score que si tous ses constats non
  conformes sont en exception valide. « Corrigé » est déclaratif : seule une nouvelle analyse change le score.
- Poids configurables : `weight_critical`, `weight_high`, `weight_medium`, `weight_low`.
- Exception : justification et date de fin à venir obligatoires ; échue, le constat redevient « à traiter ».
  Le journal d'audit trace chaque changement, sans le texte libre.
- Aucun contrôle CIS : aucun document CIS n'a été déposé. Pack `fwaudit` pour ce qu'aucun document ne couvre
  (chiffrement VPN faible), marqué « référence à vérifier ».
- Les analyses antérieures à la phase 4 sont à relancer ; l'application l'indique.
- Mesure : 10 000 règles analysées en 3 s, 40 000 constats enregistrés en 0,6 s, page affichée en 0,1 s.
- Rapports HTML, PDF, CSV et JSON adaptés au strict nécessaire ; ils sont refaits en phase 6.

Choix faits en phase 5 :
- Modifiables : règles de sécurité (contenu, nom, état, place, création, suppression). NAT, objets et règles par défaut
  restent en lecture seule : les commandes ne créent donc aucun objet.
- Zones, objets, services, profils et plages doivent exister ; adresse IP, application du catalogue, catégorie d'URL et
  utilisateur se saisissent directement, signalés comme à l'import. Zone absente d'un export Panorama : admise.
- Règle poussée par Panorama : non modifiable sur le pare-feu. Règle Panorama : modifiée dans tous ses contextes.
- Suppression refusée si la règle porte un réglage non interprété ou un ciblage : le retour arrière la recréerait plus
  large. La désactiver reste possible.
- Annulation de la plus récente à la plus ancienne, un correctif groupé d'un bloc. L'historique garde ce qui est annulé.
  Un écran périmé est refusé, pour ne pas écraser le travail d'un collègue.
- Changer un critère remet l'utilisation de la règle à « indéterminé ».
- Correctifs en un clic, pour les seuls cas sans choix à faire : log de fin de session (FLT-004, BP-005), désactivation
  (FLT-008, 009, 013, 014), suppression (FLT-006). Les exceptions valides sont épargnées. Packs 2.1.0.
- Commandes : une valeur qui ne s'écrit pas sûrement devient une note « à traiter à la main ». Pas de `commit`.
  Lecture et téléchargement réservés à l'auditeur et à l'administrateur ; téléchargement journalisé.
- Exports Panorama importés avant cette phase : à réimporter avant de les modifier (ciblage non retenu).
- Mesure sur 10 000 règles : copie ouverte en 0,25 s, chaque modification sous 0,3 s, 1 000 règles corrigées en 3,6 s,
  commandes en 0,6 s.

Choix faits en phase 6 :
- PDF, Word et HTML : synthèse direction (score, gravités, cinq premiers risques, traitement), détail technique, méthode
  et limites. 50 constats au plus par contrôle, le reste étant compté ; Excel et CSV sont complets.
- Excel : synthèse, plan d'action filtrable avec colonnes « Responsable » et « Échéance » à remplir, contrôles. Toutes
  les valeurs importées sont écrites en texte, sans formule ni lien.
- CSV : les colonnes changent par rapport à la phase 4 (suivi, preuve, emplacement, responsable, échéance).
- Suivi, exceptions et score sont ceux du jour du rapport. Le JSON reste le résultat brut, sans le suivi.
- Un rapport de copie de travail le dit en tête, de même si la copie a changé depuis l'analyse.
- PDF : police Helvetica du lecteur, non embarquée ; un caractère hors WinAnsi devient « ? », et le rapport le signale.
- Commentaires et justifications, saisis librement, figurent dans les rapports : ne pas y écrire de secret.
- Commandes `set` : livrées en phase 5, depuis l'onglet Modifications.
- Mesure sur 40 000 constats : lecture en 1,1 s, PDF 0,2 s, Word 0,9 s, Excel 3 à 4 s, moins de 300 Mo de mémoire.

Choix faits en phase 7 :
- Paquet : image, `compose.yaml`, guides, dossier SSI (SBOM, licences, rapport de scan daté), empreintes de l'image.
- Restauration : services arrêtés, sinon refus ; ancienne base conservée, sessions fermées, action journalisée. Une base
  plus récente que l'application est refusée, avec un message clair.
- Réglages dans `fwaudit.env`, conservé lors des mises à jour.
- Le paquet est essayé même si le scan échoue, pour ne pas masquer un autre défaut, mais il n'est alors pas publié.
- Essai du 2027-01-01 avec l'image Alpine réelle (48 Mo), sur une machine sans réseau : installation, sauvegarde,
  restauration, mise à jour avec migration, retour arrière et désinstallation réussis. Même essai réussi
  sur GitHub.

Podman (ajouté le 2027-01-01) :
- Même image, mêmes données, mêmes limites. Compte dédié `fwaudit`, services systemd de l'utilisateur, sauvegarde
  nocturne par minuterie. Guide : `docs/guides/podman.md`, exécuté par `scripts/test_podman.sh`.
- Guide essayé en entier, compte coupé du réseau : sous Podman 5.7 par la CI, avec systemd et limites mémoire appliquées
  par le noyau ; sous Podman 4.9.3 sans ces deux points, faute de cgroups v2. Non essayé : SELinux (RHEL).
- `deploy/podman/deployer.sh` (à valider) : installation et mise à jour en une commande. Essayé par `scripts/test_deployer.sh` :
  refus sans signature, port déjà pris puis relance, certificat remplacé, données et clé conservées, version plus ancienne.
- `docs/guides/depuis-github.md` (à valider) : du dépôt au premier audit. Commandes exécutées une fois sur un clone neuf et un
  serveur vierge, sauf la base de Grype, les paquets système et le pare-feu. La CI exécute les mêmes constructions et scans ; un test
  compare la version et l'empreinte de Grype.

Choix faits en phase 8 :
- Un fichier de l'archive est reconnu à son contenu, et rattaché à son pare-feu par le numéro de série dans son chemin, à
  défaut par un nom d'hôte unique. Non rattaché : audité seul, sans héritage. Manquant, illisible ou en double : signalé.
- La valeur locale l'emporte sur le template, le template prioritaire sur les autres. Chaque remplacement est signalé.
- Vsys sans device group : audité sur ses seules règles locales. Niveau sans pare-feu : affiché, « non audité ».
- Un export Panorama seul donne aussi l'arborescence et les scores, sans les règles locales.
- Réglage absent (NTP par exemple) : le constat reste sur chaque pare-feu, aucun niveau ne le définissant.
- Dans un import Panorama, les règles propres à un pare-feu sont en lecture seule : importer sa configuration pour les modifier.
- Nouvelle limite `max_archive_kept_mb` (256) : taille cumulée des configurations lues dans une archive.
- Imports Panorama antérieurs : à réimporter pour l'arborescence ; d'ici là, analysés comme avant.
  Le suivi d'un constat hérité est alors à ressaisir, sa définition ayant un nouvel identifiant.
- Mesure, avec 2 000 objets et 500 règles partagés : 45 équipements lus en 8 s et analysés en 11 s, 560 Mo de mémoire, soit
  environ 8 Mo et 0,4 s par pare-feu. Extrapolé, non mesuré : environ 300 pare-feu de cette taille dans les 4 Go du worker.

Choix faits en phase 9 :
- La fiche d'un constat devient l'écran de traitement, à la même adresse. Un seul enregistrement porte la règle et le suivi :
  tout est accepté, ou rien. La copie de travail n'est créée que si la règle change.
- Règle modifiée, supprimée ou corrigée automatiquement : « À traiter » devient « Corrigé ». Un autre choix est respecté.
  Le score ne bouge qu'après une nouvelle analyse de la copie, qui seule confirme la correction.
- Le correctif automatique met à jour le suivi et garde l'utilisateur sur la liste, au lieu d'ouvrir les modifications.
- `static/findings.js`, local et sans dépendance : avertit d'une saisie non enregistrée et garde la saisie si une requête
  échoue. Sans JavaScript, l'écran reste utilisable, page par page.
- Seules les règles de sécurité se corrigent ici. Objets, réglages système et absence de rejet final : suivi seulement.

## 6. Points ouverts
- Export groupé de Panorama : essayé sur une archive synthétique seulement, la disposition réelle n'étant pas publiée.
  **À confirmer sur un fichier réel.** Une configuration placée dans une archive imbriquée n'est pas lue, mais signalée.
- Option de Panorama qui force les valeurs de template sur le pare-feu : inconnue de l'export, non prise en compte.
  L'audit suppose aussi que la politique de Panorama est poussée sur tous les pare-feu.
- Objet inutilisé ou en double défini sur Panorama : non jugé.
- Commandes `set` : mots et chemins d'une règle vérifiés dans la hiérarchie officielle de PAN-OS 11.1. **À confirmer sur
  un équipement de test**, faute de page publique : `move`, `rename`, suppression d'un seul membre, et chemins Panorama
  `device-group … pre-rulebase` et `shared pre-rulebase`.
- Une règle créée sur Panorama n'apparaît dans la copie que pour les pare-feu ayant déjà une règle de la même base.
- À confirmer sur des fichiers réels, la documentation publique ne le précisant pas : emplacement des règles
  poussées dans la configuration fusionnée, disposition du tableau `show rule-hit-count`, chemin des sorties de
  commandes dans l'archive, chemin des règles par défaut redéfinies. Lecture tolérante ; tout écart est signalé.
- Taille des tech-support : l'import est limité à 64 Mo (`max_config_mb`, 1 024 au plus) ; une archive réelle peut
  être plus grosse. À ajuster selon vos fichiers, avec la mémoire des conteneurs.
- Option Panorama « les objets des ancêtres l'emportent » non gérée : le niveau le plus proche l'emporte toujours.
- Applications, catégories d'URL et profils prédéfinis : le catalogue Palo Alto n'étant pas embarqué, un nom absent
  de la configuration est supposé du catalogue, et signalé comme tel.
- HA, VPN et routage concernent l'équipement entier ; ils sont rattachés au premier vsys.
- Base SQLite : sans secret, mais adresses et règles en clair, car la recherche côté serveur l'exige. Seuls
  les fichiers sources sont chiffrés. Recommandation : volume sur disque chiffré.
- Sortie réseau de `web` : ni internet ni réseau distant, mais l'hôte lui-même reste joignable, comme un réseau ayant une
  route vers le conteneur. Une règle du pare-feu de l'entreprise est recommandée dans le dossier SSI.
- Docker rootless : documenté, non essayé en CI. Pour un usage sans privilège, Podman est essayé.
- Première version : 1.0.0. La mise à jour est essayée depuis une base au schéma précédent, pas encore depuis une vraie
  version antérieure.
- Clé de signature à créer par l'éditeur (`docs/guides/publication.md`) ; la CI n'en emploie qu'une jetable.
- Référentiels ANSSI et Palo Alto : lus le 2027-01-01, catalogue et empreintes dans `docs/referentiels/`. 21 contrôles
  sur 27 ont une référence vérifiée. Les six PDF de l'ANSSI (Licence Ouverte) sont dans le dépôt : exception
  accordée le 2027-01-01 à la limite de 500 Ko, pour ces seuls fichiers et plafonnée à 3 500 Ko.
  Le contrôle « données réelles » les exempte aussi, à empreinte SHA-256 identique seulement.
- CVE-2026-159452 (`sqlite-libs` 3.54.1-r2, haute), relevée par la CI le 2027-01-02 : aucun correctif dans Alpine 3.25. Edge a la
  version 3.55.0-r1, dont l'effet sur cette CVE n'est pas vérifié. Elle bloque aussi la livraison ; aucune exception posée.
- CVE-2026-120664 (OpenSSL 3.5.10, haute, publiée le 2026-12-22) : aucun correctif dans Alpine 3.25 ni edge au
  2027-01-01. Le scan d'image échoue, comme prévu par D8 ; aucune exception n'est posée. Le défaut demande un
  rappel de vérification qui accepte toutes les erreurs de certificat, ce que l'application n'utilise pas.
  La roue `cryptography` 51.0.1 embarque aussi OpenSSL (4.1.1, 1er décembre 2026), invisible pour Grype :
  à suivre à la main à chaque avis OpenSSL.
