# Convertir une configuration

La conversion produit, à partir d'un import, la configuration d'un autre constructeur. Elle est
**exportée seulement** : rien n'est envoyé à un équipement. Détails de conception : ADR-0020.

## 1. Lancer la conversion
Rôle nécessaire : auditeur sur le périmètre de l'import.

1. Ouvrez l'import (état « analysé »), section **Conversions**.
2. Choisissez l'équipement. Un export de console en contient plusieurs : ils se convertissent un par un.
3. Choisissez le constructeur cible, puis **Lancer la conversion**.
4. Actualisez la page jusqu'à l'état « terminé ».

## 2. Lire le résultat
**Points à reprendre**, du plus grave au moins grave :

| Criticité | Que faire |
|---|---|
| Bloquant | À traiter avant tout chargement : la règle peut ouvrir du trafic, ou est écrite désactivée |
| Perte | Un élément n'a pas été repris, ou l'est en plus restreint |
| Avertissement | À relire (noms adaptés, écriture différente) |

**Comparaison avant / après** : seules les règles qui diffèrent sont affichées ; un lien montre toutes les
règles. Commencez par celles marquées « **peut ouvrir du trafic** ».

La comparaison ne recopie pas ce que le convertisseur croit avoir écrit : l'application relit la
configuration produite et compare le contenu réel des règles.

## 3. Acquitter et télécharger
S'il reste des points bloquants, la configuration n'est pas téléchargeable. Indiquez comment ils seront
traités, puis **Acquitter les points bloquants**. Votre nom, la date et le motif sont conservés ;
l'acquittement et chaque téléchargement sont journalisés.

Les rapports (HTML, PDF, CSV, JSON) se téléchargent avant comme après. Pour une grande politique, préférez
le CSV : le PDF est tronqué au-delà d'un certain nombre de pages, et le signale.

## 4. Avant de charger la configuration
- Reprenez les règles écrites **désactivées** et les points bloquants.
- Ressaisissez les secrets : ils ne sont jamais restitués.
- Vérifiez interfaces, routes, VPN et administration : la comparaison porte sur les règles, le NAT et les
  routes.
- Testez en lab, puis pendant une fenêtre de maintenance, avec un retour arrière prêt.

## 5. Limites à connaître
- **Vers Check Point** : une règle qui a zones et adresses perd ses zones. Depuis un ASA, presque toutes les
  autorisations sont donc bloquantes.
- **Vers FortiOS** : le NAT d'un autre constructeur est à recréer.
- **Vers PAN-OS** : le port traduit d'un NAT de destination est à ajouter à la main.
- La liste complète et les points à vérifier sont dans l'ADR-0020.

## 6. Par l'API
| Requête | Effet |
|---|---|
| `GET /api/v1/imports/{id}/devices` | équipements et constructeurs cibles possibles |
| `POST /api/v1/imports/{id}/conversions` | lance (`device_id`, `target`) |
| `GET /api/v1/imports/{id}/conversions` | conversions d'un import |
| `GET /api/v1/conversions/{id}` | état et résultat |
| `POST /api/v1/conversions/{id}/acknowledge` | acquitte (`reason`) |
| `GET /api/v1/conversions/{id}/export` | configuration convertie |
| `GET /api/v1/conversions/{id}/report?format=csv` | rapport |

Les requêtes `POST` exigent l'en-tête `X-CSRF-Token`.
