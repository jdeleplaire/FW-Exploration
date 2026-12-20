# ADR-0015 — Import d'un export Panorama : politique effective par pare-feu géré

- **Statut :** proposé (phase 5.1, en attente de validation)
- **Date :** 2026-12-20
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
Le responsable du projet a demandé l'import depuis les consoles de management centralisées
(Panorama, FortiManager, SmartConsole…). Il a tranché trois points le 2026-12-20 :
- **fichier exporté** : l'opérateur exporte la configuration depuis la console puis la téléverse ;
  aucune connexion à la console (C5 : aucun appel réseau sortant, aucun identifiant de console
  stocké) ;
- **Panorama d'abord** (phase 5.1), puis un constructeur et sa console par sous-phase ;
- **une politique par pare-feu géré** : l'audit porte sur ce qui s'applique réellement à chaque
  équipement, pas sur des groupes isolés.

Le périmètre v1 (`docs/phase0/perimetre-v1.md`) plaçait Panorama en v1.1 : il entre dans la v1.
L'ADR-0012 laissait les éléments Panorama en blocs non analysés.

Contraintes concernées : C5 (hors ligne), C9 (conversion par le NIR), C10 (jeux synthétiques),
§6 (fichiers hostiles), §12 (ne jamais inventer une référence constructeur).

## Options envisagées
1. **Un contexte par device group**, sans recomposer la vue par pare-feu. Simple, mais l'audit ne
   reflète pas la politique d'un équipement (héritage, ciblage des règles, templates). Écartée par
   le responsable du projet.
2. **Une politique effective par pare-feu géré** : l'import recompose, pour chaque pare-feu et
   chaque vsys, la politique telle que Panorama la pousse. Retenue.

## Décision

### Format accepté
L'export de configuration de Panorama (`running-config.xml` ou instantané nommé) : racine
`<config version="…">`, comme un pare-feu. Détection par le contenu : présence d'un élément
`<device-group>`, `<template>` ou `<template-stack>`. Le parseur PAN-OS (ADR-0012) refuse
désormais ces fichiers pour ne pas les analyser comme un pare-feu autonome.

### Structure NIR produite
| Panorama | NIR |
|---|---|
| Panorama lui-même | `Device` rôle `panorama`, un contexte `panorama` : administration de Panorama (comptes de `mgt-config`, `deviceconfig/system`) et blocs non analysés de niveau Panorama |
| pare-feu géré (numéro de série membre d'un device group) | `Device` rôle `managed-firewall`, nom = nom d'hôte du template, sinon numéro de série ; série, device group et pile de templates en extension |
| vsys d'un pare-feu (membre `vsys/entry` du device group, `vsys1` par défaut) | `Context` (`vsys`) |

### Politique effective d'un vsys
Ordre d'évaluation, en une seule base de règles de sécurité et une seule base NAT :
1. pré-règles de `shared` ;
2. pré-règles des device groups, de la racine vers la feuille ;
3. post-règles des device groups, de la feuille vers la racine ;
4. post-règles de `shared` ;
5. action implicite (refus inter-zones, autorisation intra-zone, comme l'ADR-0012).

Chaque règle porte son origine (`paloalto.rulebase_stage` = `pre`/`post`, `paloalto.scope` =
`shared` ou `paloalto.device_group`). **Une seule base** plutôt qu'une base par étape
(`Rulebase.stage` de l'ADR-0004) : le moteur d'audit calcule le masquage au sein d'une base, et une
pré-règle peut masquer une post-règle. L'export Panorama ne contient pas les règles locales des
pare-feu : l'import le signale (information) pour chaque équipement.

Ciblage (`<target>`) : une règle ciblant d'autres équipements, ou excluant celui-ci
(`negate`), est retirée de sa politique. Un ciblage illisible garde la règle et lève un
avertissement.

Hiérarchie : `readonly/…/device-group/entry/parent-dg`. Un parent inconnu ou un cycle arrête la
remontée (avertissement).

### Objets
Résolution comme sur le pare-feu : device group le plus bas d'abord, puis ses ancêtres, puis
`shared`. Un groupe d'objets d'un device group se résout dans son propre niveau et au-dessus.
Chaque objet est recopié dans le contexte avec un identifiant propre à son niveau et l'extension
`paloalto.panorama` ; l'audit le classe d'origine « héritée » (`inherited`).

### Templates
La configuration réseau et d'administration du pare-feu (zones, interfaces, routes, comptes, NTP,
SNMP, profils de gestion) provient de sa pile de templates (`template-stack`), à défaut d'un
template qui le cite directement. Les couches sont superposées : configuration propre à la pile,
puis templates dans l'ordre de la pile (le premier l'emporte). La superposition est faite par
entrée nommée et par élément ; une liste de membres est remplacée en bloc. Le parseur PAN-OS
existant analyse ensuite cette configuration superposée ; chaque élément garde la référence
d'origine (fichier, ligne, chemin dans le template).

Variables (`$nom`) dans un texte ou un nom d'entrée : valeur propre à l'équipement dans la pile,
sinon valeur de la pile, sinon valeur du template le plus prioritaire. Une variable sans valeur
reste telle quelle et lève un avertissement.

### Ce qui n'est pas livré en 5.1
- **Pas de rendu natif Panorama** : la vue par pare-feu ne permet pas de reconstituer les templates
  superposés. L'export natif d'un import Panorama est refusé avec un message explicite. Le critère
  « aller-retour » de la phase 3 est remplacé, pour Panorama, par l'équivalence entre la politique
  effective et un pare-feu autonome synthétique de même contenu (test automatisé). **À valider.**
  Les extensions d'origine (device group, étape, template) permettront de générer des corrections
  au bon niveau en phase 8.
- **Objets inutilisés à l'échelle de Panorama** : un objet hérité n'est pas signalé inutilisé
  pour un pare-feu donné, faute de pouvoir conclure sans la vue de tous les équipements. Une règle
  au niveau Panorama est à concevoir.
- Les device groups sans pare-feu géré ne sont pas audités ; ils restent en blocs non analysés
  de Panorama, signalés au rapport.

## Conséquences
- (+) L'audit de phase 4 (packs ANSSI et PAN-OS) s'applique sans changement à chaque pare-feu
  géré, et à l'administration de Panorama elle-même.
- (+) Aucune connexion à la console : rien ne change pour C5 ni pour le modèle de menaces.
- (−) Les objets de `shared` et des device groups sont recopiés dans chaque contexte : le NIR
  grossit avec le nombre de pare-feu (borné par les limites de taille, de temps et de mémoire de
  l'import isolé, ADR-0008).
- (−) Les rapports peuvent répéter un même point pour chaque pare-feu.
- Révision : à chaque version majeure de PAN-OS couverte, ou si un point ci-dessous est infirmé.

### Points à vérifier — `reference_a_verifier: true`
Ces éléments de structure viennent de la documentation publique de Panorama telle que je la
connais ; je ne peux pas en garantir l'exactitude pour chaque version : **validation demandée**,
idéalement sur un export réel (jamais commité).
1. Emplacement de la hiérarchie : `readonly/devices/entry/device-group/entry/parent-dg`.
2. Membres : `device-group/entry/devices/entry[@name=<série>]`, avec `vsys/entry` facultatif ;
   `template-stack/entry/devices/entry[@name=<série>]`.
3. Pile : `template-stack/entry/templates/member` (premier = prioritaire), configuration propre à
   la pile sous `template-stack/entry/config`.
4. Variables : `…/variable/entry[@name="$nom"]/type/<type>` dans un template, une pile, et un
   membre de pile (valeur propre à l'équipement).
5. Précédence des objets : par défaut le device group le plus bas l'emporte. Le réglage Panorama
   « les objets des ancêtres l'emportent » n'est pas lu : s'il est actif, la résolution diffère.
6. Ciblage : `<target><devices><entry name="<série>">…</entry></devices><negate>yes|no</negate>`.
