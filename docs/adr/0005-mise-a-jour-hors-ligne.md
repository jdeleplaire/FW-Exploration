# ADR-0005 — Mise à jour hors ligne par paquets signés

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
C5 (hors ligne) et C6 (mise à jour prévue dès la conception), §7 du prompt maître. Deux modes de
déploiement : Linux (systemd) et Docker. Décision Q4 : en mode Docker, l'application ne pilote pas
Docker (pas de socket Docker monté, qui équivaudrait à un accès root à l'hôte).

## Décision

### 1. Format `.fwupd`
Archive tar **non compressée** (la compression est faite fichier par fichier) :
```
manifest.json          # métadonnées, empreintes, compatibilité
manifest.sig           # signature Ed25519 détachée du manifeste (octets exacts)
payload/
  wheels/*.whl         # application et dépendances (mode Linux)
  images/*.tar.zst     # images Docker (mode Docker)
  rules/*.tar.zst      # packs de règles d'audit
  sbom.cdx.json        # SBOM CycloneDX
  RELEASE_NOTES.md
```
`manifest.json` contient : `format_version`, `key_id`, `created_at`, `kind` (`application`,
`rules`, `mixed`), versions cibles (application, NIR, schéma de base, pack de règles), versions
**minimales** depuis lesquelles la mise à jour s'applique, liste exhaustive des fichiers avec taille
et SHA-256.

### 2. Vérification
1. Lecture du manifeste seul, taille plafonnée ; vérification de la signature avec la clé publique
   embarquée désignée par `key_id`. Échec : arrêt, rien n'est extrait.
2. Extraction contrôlée : seuls les chemins listés dans le manifeste, pas de lien, pas de chemin
   absolu ni `..`, tailles vérifiées pendant l'extraction (protection contre les archives piégées).
3. Vérification SHA-256 de chaque fichier ; tout fichier non listé est refusé.
4. Contrôle de compatibilité (matrice ci-dessous) et de non-régression de version (un paquet plus
   ancien que la version installée est refusé, sauf procédure de retour arrière explicite).

### 3. Application
| Étape | Mode Linux | Mode Docker |
|-------|-----------|-------------|
| Import et vérification | interface (rôle `admin`) ou CLI | interface ou CLI |
| Sauvegarde automatique | `pg_dump` + données applicatives, horodatée | idem, via le conteneur applicatif |
| Application | nouveau venv installé **à côté** de l'ancien depuis les wheels, bascule par lien symbolique | **CLI hôte** `fwaudit-host-update` : `docker load`, mise à jour des étiquettes dans le compose |
| Migrations | `alembic upgrade` | idem, conteneur ponctuel |
| Contrôles de bon fonctionnement | sonde de santé et autotests (connexion base, chargement des règles, parsing d'une fixture embarquée) | idem |
| Retour arrière | sur échec : rebascule du lien, restauration de la base | sur échec : étiquettes précédentes, restauration de la base |

Les **packs de règles seuls** (`kind: rules`) s'appliquent depuis l'interface dans les deux modes,
sans redémarrage ni migration : ce sont des données versionnées, chargées et validées par schéma.

### 4. Versionnement et compatibilité
Trois versions sémantiques indépendantes : application, NIR, pack de règles. La matrice de
compatibilité est livrée dans l'application (`updates/compatibility.toml`) et dans chaque manifeste
(`requires.app`, `requires.nir`). Un pack de règles déclare l'intervalle de versions NIR qu'il sait
évaluer.

### 5. Construction
`scripts/build_update.py`, exécuté sur un poste connecté : téléchargement des wheels épinglées (avec
empreintes) depuis `uv.lock`, construction et export des images, `pip-audit` et scan d'image
(**bloquants**), SBOM, manifeste. La **signature** se fait dans une étape séparée, sur le poste hors
ligne détenteur de la clé (ADR-0010) : le script produit le manifeste, le poste de signature produit
`manifest.sig`.

## Options écartées
- **Mise à jour pilotée depuis le conteneur via le socket Docker** : élévation de privilèges.
- **Format signé tiers (TUF, minisign)** : TUF est pertinent mais conçu pour des dépôts en ligne ;
  ses bibliothèques ajoutent des dépendances. Le manifeste signé reprend ses principes utiles
  (empreintes, versions minimales, identifiant de clé, anti-régression).

## Conséquences
- (+) Aucune connexion réseau, chaîne de confiance vérifiable de bout en bout.
- (−) En mode Docker, l'administrateur doit exécuter une commande sur l'hôte.
- Tests de bout en bout obligatoires en phase 9 : signature invalide, fichier altéré, fichier en
  trop, version incompatible, échec de migration suivi d'un retour arrière.
