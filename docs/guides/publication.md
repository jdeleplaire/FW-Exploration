# Publier une version (éditeur)

La CI fabrique et essaie le paquet. La signature se fait à la main, hors ligne : la clé privée n'est jamais confiée au
dépôt ni à la CI.

## Une fois : créer la clé de signature
Sur un poste hors ligne, avec un support chiffré. La commande demande une phrase de passe.

<!-- essai: non -->
```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc -out fwaudit-signature.key
openssl pkey -in fwaudit-signature.key -pubout -out fwaudit-signature.pub
openssl pkey -pubin -in fwaudit-signature.pub -outform DER | sha256sum
```
Transmettez `fwaudit-signature.pub` et son empreinte par un autre canal que les paquets : en main propre, ou par
l'intranet de la SSI. Gardez deux copies de la clé privée, en deux lieux.

En cas de perte ou de vol : prévenir les destinataires, créer une nouvelle clé, signer de nouveau la dernière version.

## À chaque version
1. Mettre la même version dans `pyproject.toml`, `src/fwaudit/__init__.py`, `deploy/docker/compose.yaml`,
   `deploy/podman/`, le workflow « Security » et `docs/guides/`, puis lancer `uv lock`. Un test vérifie qu'elles concordent. Dater la section de `CHANGELOG.md`.
2. Fusionner, puis pousser l'étiquette `v1.0.0`. Le workflow « Security » construit l'image, la scanne, essaie
   l'installation, la sauvegarde, la mise à jour et la restauration sans internet.
3. Il ne publie l'artefact `paquet` que si le scan ne trouve **aucune faille haute ou critique**. Sinon, il échoue.
4. Télécharger l'artefact, le porter sur le poste hors ligne, puis le vérifier et le signer :

<!-- essai: non -->
```bash
sha256sum --check fwaudit-1.0.0.tar.sha256
openssl dgst -sha256 -sign fwaudit-signature.key -out fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
openssl dgst -sha256 -verify fwaudit-signature.pub -signature fwaudit-1.0.0.tar.sig fwaudit-1.0.0.tar
```
5. Livrer `fwaudit-1.0.0.tar`, `.sha256` et `.sig`.

Une faille haute apparue après coup se traite par une nouvelle version, jamais par une exception.
