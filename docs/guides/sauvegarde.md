# Sauvegarder et restaurer fwaudit

Une sauvegarde contient toute la base : projets, configurations, copies de travail, analyses, comptes et journal. Elle
est chiffrée par la clé maîtresse, **qui n'y figure pas** : conservez `secrets/master.key` ailleurs, dans un coffre-fort.

À sauvegarder aussi, une fois : `compose.yaml`, `.env`, `fwaudit.env` et le certificat TLS.

## Sauvegarder
Sans interrompre le service :

```bash
cd /opt/fwaudit
docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker backup /sauvegardes
sudo ls -l sauvegardes
```
Le fichier `fwaudit-AAAAMMJJTHHMMSSZ.fwbackup` est relu et vérifié avant que la commande ne se termine. Copiez-le sur un
autre serveur. Prévoir dans le volume de Docker autant d'espace libre que la taille de la base.

Pour une sauvegarde chaque nuit, avec effacement après 30 jours, créez `/etc/cron.d/fwaudit` :
```text
30 2 * * * root cd /opt/fwaudit && docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker backup /sauvegardes && find sauvegardes -name '*.fwbackup' -mtime +30 -delete
```

## Vérifier une sauvegarde
À faire régulièrement, sur la dernière sauvegarde. Rien n'est modifié :

```bash
cd /opt/fwaudit
SAUVEGARDE=$(sudo ls sauvegardes | grep fwbackup | tail -n 1)
docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker restore --check "/sauvegardes/$SAUVEGARDE"
```

## Restaurer
Tout ce qui a été fait après la sauvegarde disparaît. `SAUVEGARDE` est ici la plus récente ; donnez-lui un autre nom de
fichier au besoin.

```bash
cd /opt/fwaudit
SAUVEGARDE=$(sudo ls sauvegardes | grep fwbackup | tail -n 1)
docker compose down
docker compose run --rm --no-deps --interactive=false -T -v /opt/fwaudit/sauvegardes:/sauvegardes worker restore "/sauvegardes/$SAUVEGARDE"
docker compose up -d --wait
docker exec fwaudit-web-1 fwaudit verify-audit-log
```
Toutes les sessions sont fermées : chacun se reconnecte, avec le mot de passe qu'il avait à la date de la sauvegarde.
Vérifiez la liste des comptes : un compte désactivé depuis est de nouveau actif.

L'ancienne base reste dans le volume sous le nom `fwaudit.db.avant-restauration`, remplacée à la restauration suivante.

## Restaurer sur un nouveau serveur
1. Suivez [`installation.md`](installation.md) jusqu'à l'étape 4, **sans créer de clé** : à l'étape 3, ne lancez pas
   `generate-master-key` et copiez votre `master.key` dans `secrets/` (propriétaire 10001, droits 0400).
2. Copiez la sauvegarde dans `sauvegardes/`, avec le même propriétaire.
3. Suivez « Restaurer » ci-dessus. Il n'y a pas d'administrateur à créer.

## Messages d'erreur
| Message | Que faire |
|---|---|
| `clé maîtresse différente, fichier altéré ou tronqué` | reprendre la clé d'origine, ou recopier le fichier |
| `la base est utilisée` | `docker compose down`, puis recommencer |
| `version plus récente de l'application` | installer la version qui a fait la sauvegarde, ou une plus récente |
| `le journal d'audit de la sauvegarde est ROMPU` | la base est restaurée, mais le journal a été modifié : prévenir la SSI |
