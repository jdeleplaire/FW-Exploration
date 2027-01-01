# Référentiels utilisés par les contrôles

Catalogue des sources citées dans `rules/`. Il contient des métadonnées et des liens, pas le texte des documents.

État de vérification au 2027-01-01 : les sites de l'ANSSI et de Palo Alto Networks n'étaient pas joignables
depuis l'environnement de développement. Les informations ci-dessous viennent de résultats de recherche web ;
**aucun document n'a encore été lu**. Les sections et numéros de recommandation restent donc à relever, et
chaque contrôle garde `reference_a_verifier: true`.

## ANSSI

| Document | Référence, version | Date | Licence | Lien |
|---|---|---|---|---|
| Recommandations pour la définition d'une politique de filtrage réseau d'un pare-feu | à relever | à relever | à relever | [PDF](https://cyber.gouv.fr/sites/default/files/IMG/pdf/NP_Politique_pare_feu_NoteTech.pdf) |
| Note sur le nettoyage d'une politique de pare-feu (titre exact à relever) | DAT-NT-32/ANSSI/SDE/NP | 2016-08-04 | à relever | [PDF](https://cyber.gouv.fr/sites/default/files/2016/08/np_nettoyage-politique-pare-feu.pdf) |
| Préconisations pour les pare-feux d'une zone exposée à Internet (titre exact à relever) | ANSSI-PA-044, v1 | à relever | à relever | [PDF](https://cyber.gouv.fr/sites/default/files/2018/01/guide_preconisations-pare-feux-zone-exposee-internet_anssi_pa_044_v1.pdf) |
| Guide sur la passerelle Internet sécurisée (titre exact à relever) | v3.0 | 2020-06-19 | à relever | [PDF](https://cyber.gouv.fr/sites/default/files/2020/06/anssi-guide-passerelle_internet_securisee-v3.pdf) |
| Recommandations relatives à l'administration sécurisée des systèmes d'information | ANSSI-PA-022, v3.0 | 2021-05-11 | à relever (v2.0 anglaise : Licence Ouverte 2.0) | à relever |
| Recommandations de sécurité pour l'architecture d'un système de journalisation | ANSSI-PA-012, v2.0 | 2022-01-28 | Licence Ouverte 2.0 (Etalab) | [PDF](https://cyber.gouv.fr/sites/default/files/2022/01/anssi-guide-recommandations_securite_architecture_systeme_journalisation.pdf) |

La recherche n'a fait apparaître aucun guide de l'ANSSI propre à PAN-OS.

## Palo Alto Networks

Documentation de l'éditeur : liens et titres seulement, conditions de réutilisation non lues.

| Page | Sujet | Lien |
|---|---|---|
| Security Policy Rule Best Practices | règles, applications, profils, journalisation | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/security-policy-rule-best-practices) |
| Security Policy Rulebase Best Practices | ordre des règles, règles masquées, revue | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/security-policy-rulebase-best-practices) |
| Policy Optimizer Best Practices | règles inutilisées | [page](https://docs.paloaltonetworks.com/best-practices/security-policy-best-practices/security-policy-best-practices/deploy-security-policy-best-practices/policy-optimizer-best-practices) |
| Deploy Administrative Access Best Practices (10.1) | accès d'administration | [page](https://docs.paloaltonetworks.com/best-practices/10-1/administrative-access-best-practices/administrative-access-best-practices/deploy-administrative-access-best-practices) |

## Règles de mise à jour

- Ne passer `reference_a_verifier` à `false` qu'après lecture du document, avec section ou numéro relevé.
- Un PDF n'est ajouté au dépôt que si sa licence, lue dans le document, autorise la rediffusion ; la source est citée.
- Aucun de ces liens n'est suivi par l'application à l'exécution.
