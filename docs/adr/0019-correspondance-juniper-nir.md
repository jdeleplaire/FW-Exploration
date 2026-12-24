# ADR-0019 — Correspondance Juniper ↔ NIR (SRX)

- **Statut :** accepté (validé le 2026-12-24)
- **Date :** 2026-12-24
- **Décideurs :** responsable du projet (validation), agent de développement (proposition)

## Contexte
La sous-phase 5.5 ajoute les pare-feu Juniper SRX sous Junos. Décisions toujours en vigueur :
**fichier exporté** (aucune connexion, C5), **une politique par pare-feu**.

Particularités à traiter :
- une même configuration s'affiche en trois écritures : commandes `set`, accolades, XML ;
- des **groupes de configuration** (`apply-groups`) ajoutent des instructions ailleurs dans le fichier ;
- les politiques sont rangées par **paire de zones**, puis dans une liste **globale** ;
- les adresses viennent d'un **carnet** global ou propre à une zone : un même nom peut désigner deux
  adresses ;
- le NAT est rangé en trois familles, évaluées à des moments différents ;
- `deactivate` neutralise une instruction sans l'effacer.

Le format NIR (ADR-0004) ne change pas.

## Options envisagées
1. **Un analyseur par écriture.** Écartée : trois lectures à maintenir, avec un risque d'écart.
2. **Exiger `| display set`.** Écartée : le périmètre v1 prévoit les trois écritures.
3. **Ramener les trois écritures à une même suite d'instructions `set`, puis les analyser une seule
   fois.** Retenue.

## Décision

### Format et détection
| Analyseur | Fichier | Détection |
|---|---|---|
| `juniper.junos` | `show configuration`, avec `\| display set` (à préférer), sans option, ou avec `\| display xml` | instructions, blocs ou élément `configuration` propres à Junos |

Les secrets sont masqués à la lecture de chaque instruction. Le XML passe par `core/xml.py`.

### Structure NIR produite
| Junos | NIR |
|---|---|
| fichier | `Device` ; un contexte principal, puis un par `logical-systems` et par `tenants` |
| interface logique (`ge-0/0/0.0`), `security-zone` | `Interface`, `Zone` |
| carnets d'adresses, `applications`, applications prédéfinies citées | objets et groupes |
| politiques de paires de zones, puis globales | une seule `Rulebase`, dans cet ordre |
| `default-policy` | action implicite ; refus si elle est absente |
| NAT statique, de destination, de source | trois `NatRulebase`, dans cet ordre |
| `routing-options static` | routes statiques, préférence 5 par défaut |
| `system services` **et** `host-inbound-traffic` | services d'administration par interface : un service n'est ouvert que s'il est activé et admis par la zone |
| comptes, délais, NTP, syslog, SNMP, AAA, bannière | administration |
| VPN, routage dynamique, filtres sans état, IDP, `screen` | conservés, non audités |

- L'adresse de destination d'une politique est l'adresse **réelle**, après NAT de destination.
- Dans une famille de NAT, les `rule-set` sont rangés du plus précis au moins précis : interface,
  zone, instance de routage.
- Les groupes sont appliqués avant l'analyse ; une valeur locale l'emporte. Les instructions
  héritées ne sont pas recopiées à l'export : `groups` et `apply-groups` le sont.

### Rien n'est élargi en silence
- Une politique sans action ou sans critère obligatoire, ou une règle NAT non comprise, est mise de
  côté telle quelle, avec un point **bloquant**.
- Un nom non défini devient un ensemble opaque, jamais « any ».
- Un critère sans équivalent (catégorie d'URL, tunnel VPN, RPC dynamique…) marque la règle
  `juniper.approximated`.
- Le trafic en « mode packet-based », que la politique ne contrôle pas, est signalé.

### Conservation et aller-retour
- Même principe que l'ADR-0018 : lignes d'origine et empreinte par élément ; seul ce qui a été modifié
  est régénéré, en gardant les options que le NIR ne porte pas.
- L'export est toujours en commandes `set`, quelle que soit l'écriture importée.
- Critère vérifié : `parse → render → parse` équivalent et second rendu identique, sur les quatre
  configurations synthétiques et sous altérations aléatoires.

### Conversion
Vers Junos :
- toutes les politiques sont écrites dans la liste **globale**, avec leurs zones en critère : c'est
  la seule forme qui garde l'ordre d'origine entre paires de zones ;
- une autorisation qui perdrait un critère est écrite **désactivée**, avec un point bloquant ; un
  refus reste actif, plus large, également signalé ;
- le NAT est réparti dans les trois familles, en `rule-set` qui ne se recouvrent pas ; une règle sans
  équivalent n'est pas écrite et est signalée ;
- plusieurs contextes deviennent des systèmes logiques ; plusieurs équipements, des sections
  séparées dans le même fichier, avec un point bloquant : une section par pare-feu.

Depuis Junos, un point **bloquant** est levé pour : une règle visant une adresse traduite, une
politique vers la zone `junos-host`, le mode paquet, les règles approchées ou mises de côté.

### Audit
Pack `rules/juniper` 1.0.0, cinq règles, toutes `reference_a_verifier: true` : trafic en mode paquet,
zone sans `screen`, connexion SSH de root, délai d'inactivité supérieur à 10 minutes, politique par
défaut qui accepte.

### Partage du code
Constantes et syntaxe dans `vendors/juniper.py` ; conservation des lignes d'origine, commune avec
Cisco, dans `vendors/provenance.py`. **Aucune dépendance nouvelle.**

## Conséquences
- (+) Les trois écritures donnent le même résultat, groupes de configuration compris.
- (+) Une configuration non modifiée, importée en `set`, est rendue ligne pour ligne, secrets exceptés.
- (−) La protection `screen` est jugée présente ou absente ; son contenu n'est pas audité.
- (−) Une règle visant une instance de routage est lue pour « toutes zones », et marquée approchée.
- (−) Les filtres sans état (`firewall filter`) peuvent bloquer un trafic que l'audit croit permis.
- (−) Security Director n'est pas lu : importer la configuration de chaque SRX.
- Révision : à chaque version majeure couverte, ou si un point ci-dessous est infirmé.

### Points à vérifier — `reference_a_verifier: true`
**Validation demandée**, idéalement sur un export réel (jamais commité).

Appuyés sur la documentation ou les modèles YANG publiés par Juniper :
1. Ordre des politiques : paire de zones, globales, puis `default-policy` (refus par défaut).
2. Ordre du NAT : statique, destination, routage et politique, source.
3. Priorité entre `rule-set` : interface, zone, instance de routage.

Sans source officielle consultée, ou déduits d'un autre outil :
4. Contenu des applications prédéfinies `junos-*`, relevé dans le code de Batfish (Apache-2.0) ;
   en particulier `junos-ping`, lu comme tout ICMP.
5. Rang des politiques héritées d'un groupe : placées après les politiques locales.
6. Marques `inactive` et héritage dans la sortie XML ; mots des blocs XML non analysés, repris tels
   quels en commandes `set`.
7. `idle-timeout` : le délai retenu est celui de la classe la plus permissive ; aucun si l'une des
   classes utilisées n'en fixe pas.
8. `root-login` absent : la valeur par défaut dépend de la version, donc aucun constat.
9. Règle NAT avec port mais sans protocole : lue comme TCP et UDP.
10. Caractères et longueurs admis pour les noms (63 au plus) ; nombre d'adresses par règle NAT et de
    termes par application.
11. `proxy-arp`, à ajouter à la main après une conversion.
12. Passage du mode paquet au mode flux : redémarrage nécessaire.
13. Les cinq références citées par le pack `rules/juniper`.
