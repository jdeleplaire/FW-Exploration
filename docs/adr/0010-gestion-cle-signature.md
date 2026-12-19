# ADR-0010 — Gestion de la clé de signature des mises à jour

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19

## Contexte
`SECURITY.md` annonce un ADR dédié. Q15 : hypothèse d'une clé détenue par le porteur du projet sur un
support matériel. La compromission de cette clé permettrait de diffuser du code arbitraire chez tous
les clients : c'est l'actif le plus sensible du projet.

## Décision
- **Algorithme :** Ed25519 (signature détachée du manifeste, ADR-0005).
- **Génération et usage :** sur un poste dédié **hors ligne**, jamais sur un poste de développement
  connecté. Stockage sur token matériel compatible Ed25519 (carte PKCS#11 ou équivalent) ; à défaut,
  fichier chiffré sur support amovible conservé au coffre, avec phrase de passe forte.
- **Clés embarquées :** l'application embarque **deux** clés publiques identifiées par `key_id`
  (clé active et clé de secours, générée en même temps et conservée séparément). Le `key_id` est
  l'empreinte SHA-256 tronquée de la clé publique.
- **Rotation :** une mise à jour signée par la clé active peut ajouter une nouvelle clé publique et
  retirer l'ancienne (fichier `trusted_keys.json` versionné, lui-même livré dans un paquet signé).
- **Révocation :** en cas de compromission de la clé active, une mise à jour signée par la **clé de
  secours** retire la clé compromise. Les versions déjà installées refusent tout paquet signé par une
  clé retirée.
- **Dépôt :** aucune clé privée, aucun fichier de clé dans le dépôt (déjà bloqué par `.gitignore`,
  `detect-private-key` et gitleaks). Les clés publiques de production sont ajoutées par commit
  relu (CODEOWNERS).
- **Développement et tests :** une paire de clés de **test** est générée à la volée par les tests et
  n'est jamais commitée. La clé publique de test n'est acceptée que si l'application est en mode
  `development`.

## Conséquences
- (+) Une compromission de la clé active est récupérable sans réinstallation.
- (−) Procédure manuelle de signature sur poste hors ligne, à documenter dans le guide
  d'exploitation (cérémonie de génération, inventaire, test annuel de la clé de secours).
