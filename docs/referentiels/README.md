# Référentiels utilisés par les contrôles

Catalogue des sources citées dans `rules/` : métadonnées, liens, et copie des guides
de l'ANSSI que leur licence permet de rediffuser.
Tous ont été consultés le 2027-01-01. Aucun lien n'est suivi par l'application à l'exécution.

## ANSSI

Licence lue dans chaque document : **Licence Ouverte** (Etalab), qui autorise la rediffusion avec mention de la
source et de la date. Fichiers publiés sur MesServicesCyber, la plateforme de l'ANSSI.

| Document | Référence, version | Date | Licence | Lien |
|---|---|---|---|---|
| Recommandations pour la définition d'une politique de filtrage réseau d'un pare-feu | DAT-NT-006/ANSSI/SDE/NP, v1.0 | 2013-03-30 | Licence Ouverte | [page](https://messervices.cyber.gouv.fr/guides/definition-dune-politique-de-pare-feu) |
| Recommandations et méthodologie pour le nettoyage d'une politique de filtrage réseau d'un pare-feu | DAT-NT-32/ANSSI/SDE/NP, v1.0 | 2016-08-04 | Licence Ouverte | [page](https://messervices.cyber.gouv.fr/guides/recommandations-et-methodologie-pour-le-nettoyage-dune-politique-de-filtrage-reseau) |
| Recommandations pour choisir des pare-feux maîtrisés dans les zones exposées à Internet | ANSSI-PA-044, v1.0 | 2018-01-22 | Licence Ouverte v1 | [page](https://messervices.cyber.gouv.fr/guides/recommandations-pour-choisir-des-pare-feux-maitrises-dans-les-zones-exposees-internet) |
| Recommandations relatives à l'interconnexion d'un système d'information à Internet | ANSSI-PA-066, v3.0 | 2020-06-19 | Licence Ouverte v2.0 | [page](https://messervices.cyber.gouv.fr/guides/recommandations-relatives-linterconnexion-dun-si-internet) |
| Recommandations relatives à l'administration sécurisée des systèmes d'information | ANSSI-PA-022, v3.0 | 2021-05-11 | Licence Ouverte v2.0 | [page](https://messervices.cyber.gouv.fr/guides/recommandations-relatives-ladministration-securisee-des-si) |
| Recommandations de sécurité pour l'architecture d'un système de journalisation | ANSSI-PA-012, v2.0 | 2022-01-28 | Licence Ouverte v2.0 | [page](https://messervices.cyber.gouv.fr/guides/recommandations-de-securite-pour-larchitecture-dun-systeme-de-journalisation) |

Aucun guide de l'ANSSI propre à PAN-OS n'a été trouvé. PA-044 et PA-066 ne sont cités par aucun contrôle.

Copies non modifiées, téléchargées le 2027-01-01. Source : ANSSI ; dates dans le tableau ci-dessus.

| Fichier | SHA-256 |
|---|---|
| [anssi-dat-nt-006-v1.0.pdf](anssi-dat-nt-006-v1.0.pdf) | `cae63c9ee41431afd3e904d58b3072593d721abca39c8f75b74f130143ce9964` |
| [anssi-dat-nt-32-v1.0.pdf](anssi-dat-nt-32-v1.0.pdf) | `dae533f93592f05123b1942bc7937716e7e961a00feb69b7181c8371d42435dc` |
| [anssi-pa-044-v1.0.pdf](anssi-pa-044-v1.0.pdf) | `bbbcd63e2189cf0d205c9c87ebfa2ad508eda7dbc79546e420067a5c7b8e40cf` |
| [anssi-pa-066-v3.0.pdf](anssi-pa-066-v3.0.pdf) | `44021a8e36e5c15e7121a858bb0c0e7543bdfaa6cb49d410c30325e3ca99781f` |
| [anssi-pa-022-v3.0.pdf](anssi-pa-022-v3.0.pdf) | `f7c943ec8788c797d4db829ddfca0919c543d3b046cec120e7433de2a3a25510` |
| [anssi-pa-012-v2.0.pdf](anssi-pa-012-v2.0.pdf) | `0678e0622c43dad22202d69b11bb3a50e746473ca061c4048a5243d2f6527dd4` |

## Palo Alto Networks

Documentation de l'éditeur : liens et titres de sections seulement. Conditions de réutilisation non lues, donc
aucune copie dans le dépôt.

| Page | Sections utiles | Mise à jour | Lien |
|---|---|---|---|
| Security Policy Rule Best Practices | Applications and Services ; Logging and Log Forwarding ; Security Profiles | 2026-01-16 | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/security-policy-rule-best-practices) |
| Security Policy Rulebase Best Practices | ordre des règles, règles masquées (« shadowing ») | 2026-01-16 | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/security-policy-rulebase-best-practices) |
| Policy Optimizer Best Practices | règles et applications inutilisées | 2026-01-16 | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/policy-optimizer-best-practices) |
| Deploy Administrative Access Best Practices (10.1) | Manage Administrator Access ; Restrict Access to the Management Interface | 2023-08-28 | [page](https://docs.paloaltonetworks.com/best-practices/10-1/administrative-access-best-practices/administrative-access-best-practices/deploy-administrative-access-best-practices) |

## Références encore à vérifier

| Contrôle | Ce que le document ne couvre pas |
|---|---|
| ANSSI-ADM-002 (SNMP v1/v2c) | R24 de PA-022 demande des protocoles sécurisés mais ne cite pas SNMP |
| ANSSI-FLT-004 (autorisation non journalisée) | R2 de PA-012 vise les équipements, pas chaque règle |
| ANSSI-FLT-009 (règle masquée) | R4 et R15 de DAT-NT-32 visent les règles redondantes, pas les actions contraires |
| ANSSI-FLT-010 (services sensibles) | R4 de DAT-NT-006 demande des sources précises, sans liste de services |
| ANSSI-FLT-014 (jamais utilisée) | R8 de DAT-NT-32 s'appuie sur les journaux, pas sur les compteurs |
| FWA-VPN-001 (chiffrement VPN faible) | aucun document du catalogue ne couvre IPsec |

## Règles de mise à jour

- Ne passer `reference_a_verifier` à `false` qu'après lecture du document, avec section ou numéro relevé.
- Un PDF n'est ajouté au dépôt que si sa licence, lue dans le document, autorise la rediffusion ; la source est citée.
