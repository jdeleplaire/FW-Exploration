# ADR-0020 — Conversion entre constructeurs, relecture et acquittement

- **Statut :** proposé, en attente de validation
- **Date :** 2026-12-28
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La phase 6 livre la conversion entre toute paire de constructeurs, avec la liste des pertes et une
comparaison avant / après. Les renderers existent depuis les phases 3 et 5, et déclarent ce qu'ils ne
savent pas écrire. Deux risques demeurent :
- une perte que le renderer **ignore** n'apparaît nulle part ;
- des noms valides chez un constructeur ne le sont pas chez un autre : objets confondus, configuration
  refusée ou, pire, destination fausse.

## Options envisagées
1. **Se fier au rapport du renderer.** Écartée : il ne peut pas signaler ses propres erreurs.
2. **Comparer les textes.** Écartée : les syntaxes diffèrent, la comparaison n'aurait pas de sens.
3. **Relire la configuration produite avec le parseur cible, puis comparer les deux NIR.** Retenue.

## Décision

### Déroulement
Un équipement est converti à la fois, dans le worker (tâche `conversion.run`) :
1. l'équipement est isolé dans un NIR à un seul équipement ;
2. le renderer cible écrit la configuration et déclare ses pertes ;
3. le texte est relu par le parseur cible, dans le même sous-processus borné qu'un import (ADR-0008) ;
4. les deux NIR sont comparés, règle par règle, sur le **contenu** des critères et non sur les noms ;
5. tout écart absent de la déclaration du renderer est ajouté au rapport (`comparison.*`).

Une configuration produite que le parseur ne sait pas relire donne un point bloquant.
La conversion ne passe que par le NIR (ADR-0001) ; le moteur ne connaît aucun parseur, la relecture lui
est fournie.

### États d'une règle
| État | Sens |
|---|---|
| identique | mêmes critères, même action |
| modifiée | action, activité ou journalisation différente |
| plus restreinte, élargie | la règle couvre moins, ou plus, de trafic |
| à vérifier | contenu non comparable (groupe dynamique, domaine, application) |
| inactive | écrite mais désactivée |
| absente, ajoutée | présente d'un seul côté |

Une règle est en plus marquée « **peut ouvrir du trafic** » si du trafic refusé à l'origine pourrait
passer : autorisation élargie, ou refus réduit, absent ou inactif. Dans le doute, la marque est posée.
Un écart ainsi marqué est toujours **bloquant** ; les autres sont des pertes. L'ordre des règles et
l'action finale sont comparés aussi.

### Adaptation du NIR avant rendu (PAN-OS, FortiOS)
`renderers/foreign.py` prépare un NIR venu d'un autre constructeur :
- noms rendus valides et uniques ; les noms changés sont listés, et le rapport cite les noms d'origine ;
- objets sans équivalent retirés des groupes et des règles ;
- règle dont un critère disparaît en entier : écrite **inactive**, point bloquant ;
- groupes mêlant IPv4 et IPv6 séparés pour FortiOS.

Les renderers Check Point, Cisco et Juniper font déjà ce travail.

### Acquittement et export
- Tant qu'un point bloquant existe, la configuration n'est **pas exportable** (ADR-0004 §8). Il faut un
  acquittement avec un motif ; auteur, date et motif sont conservés sur la conversion.
- Le journal d'audit note la demande, l'acquittement et chaque export (avec l'empreinte SHA-256). Le motif
  et le nom de l'équipement n'y figurent pas : ses lecteurs n'ont pas accès aux configurations.
- Le texte est enregistré à la conversion : l'export remet exactement la version comparée et acquittée.
- Lancer, acquitter et exporter exigent « Lancer une conversion » ; consulter exige la lecture des
  configurations ; télécharger un rapport exige « Exporter un rapport ».
- Rien n'est envoyé à un équipement.

### Interface et rapports
Comparaison côte à côte rendue par le serveur, sans JavaScript (ADR-0006). Rapports HTML, PDF, CSV et
JSON. La page et le PDF sont bornés ; les autres rapports sont complets. **Aucune dépendance nouvelle.**

## Conséquences
- (+) Une erreur de rendu devient un point du rapport au lieu de passer inaperçue.
- (+) Critère vérifié sur les configurations synthétiques : tout équipement est converti vers les quatre
  autres constructeurs, relu, et chaque règle qui diffère est citée au rapport.
- (−) Une erreur commune au parseur et au renderer d'un même constructeur échappe à la relecture.
- (−) L'acquittement porte sur la conversion entière, pas sur chaque point.
- (−) Sont comparés règles, NAT, routes et nombre d'objets. Interfaces, administration et VPN ne le sont
  pas : seules les déclarations du renderer les couvrent.
- (−) Le NAT n'est comparé que sur ce que le NIR modélise.
- Révision : à l'ajout d'un constructeur, ou si un point ci-dessous est infirmé.

### Limites constatées sur les configurations synthétiques
Toutes figurent au rapport de la conversion concernée :
- vers Check Point : une règle qui a zones **et** adresses perd ses zones (ADR-0017). Depuis un ASA, dont
  les règles sont liées à une interface, chaque autorisation est donc bloquante. Routes non écrites ;
- vers PAN-OS : port traduit d'un NAT de destination non écrit ; NAT à plusieurs services élargi ;
- vers FortiOS : règles NAT d'un autre constructeur non écrites, à recréer (VIP, pools) ;
- vers Junos : NAT IPv6 « any » réduit à IPv4 ;
- acceptation implicite finale perdue vers PAN-OS et FortiOS : le trafic concerné est refusé.

### Points à vérifier — `reference_a_verifier: true`
**Validation demandée** : ces valeurs ne s'appuient sur aucune source officielle consultée.
1. PAN-OS : noms d'objet et de règle limités à 63 caractères, de zone à 31.
2. FortiOS : noms d'objet limités à 79 caractères, de politique et de zone à 35.
3. Caractères refusés et noms réservés de ces deux formats.
4. Chargement réel d'une configuration convertie sur un équipement de lab, pour chaque constructeur.
