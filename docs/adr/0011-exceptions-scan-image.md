# ADR-0011 — Exceptions temporaires au scan de l'image (constats sans correctif)

- **Statut :** accepté (validé le 2026-12-19)
- **Date :** 2026-12-19
- **Décideurs :** mainteneur du dépôt
- **Expiration : 2027-01-18** (30 jours)

## Contexte
C7 impose zéro CVE connue et fait bloquer la CI au moindre constat ; toute exception exige un ADR
et une date d'expiration. L'image minimale (ADR-0009, amendement 2) a ramené les constats Grype
de 195 à 29. Les 29 restants touchent des composants impossibles à retirer (glibc, libgcc, OpenSSL,
interpréteur Python) ou un module retiré dans le même changement (`libbz2`, voir ci-dessous). Aucun
n'a de correctif publié : Debian les marque *won't fix* ou n'a pas de version corrigée, et Python
ne les corrige qu'en 3.16.0, non publiée, sans version 3.15.x corrigée.

## Options envisagées
1. Relever le seuil du scan (`--fail-on high` ou `--only-fixed`) : simple, mais assouplit C7 pour
   toutes les CVE futures. Écartée.
2. Exceptions nominatives, liées à la version exacte du paquet, datées et à courte échéance.
   Retenue.

## Décision
- Retrait du module `bz2` de l'image (aucun usage à ce jour) : le constat `libbz2-1.0`
  (CVE-2026-42250) disparaît. À réévaluer en phase 4 (import de logs compressés).
- Les 28 constats ci-dessous sont ignorés dans `deploy/docker/grype.yaml`, chacun lié au paquet
  et à sa version exacte : toute mise à jour du paquet fait réapparaître le constat et impose une
  nouvelle décision.
- Le seuil reste `--fail-on negligible` : toute autre CVE, présente ou future, bloque la CI.
- `scripts/check_scan_exceptions.py` fait échouer la CI quand une exception a expiré, n'a pas de
  date, ou cite une CVE absente de cet ADR. Le scan quotidien de `security.yml` rend l'expiration
  effective même sans nouveau commit.

**Justification : absence de correctif publié uniquement.** L'analyse d'atteignabilité de chaque
CVE (code vulnérable appelé ou non par fwaudit) **n'a pas été faite** : les sources (NVD, suivi
de sécurité Debian) n'étaient pas accessibles depuis l'environnement de développement. Aucune de
ces exceptions ne doit être présentée comme « non exploitable ».

## Constats concernés

| Paquet | Version | CVE | Gravité | Correctif |
|---|---|---|---|---|
| `libc6` | 2.41-12+deb13u6 | CVE-2010-4756 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2018-20796 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2019-1010022 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2019-1010023 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2019-1010024 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2019-1010025 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2019-9192 | Negligible | aucun correctif publié |
| `libc6` | 2.41-12+deb13u6 | CVE-2026-145112 | Low | aucun correctif (won't fix) |
| `libc6` | 2.41-12+deb13u6 | CVE-2026-146837 | High | aucun correctif (won't fix) |
| `libc6` | 2.41-12+deb13u6 | CVE-2026-146838 | High | aucun correctif (won't fix) |
| `libc6` | 2.41-12+deb13u6 | CVE-2026-148716 | Low | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-102010 | High | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-114690 | Medium | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-114691 | Medium | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-115455 | Negligible | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-115456 | Low | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-125709 | Medium | aucun correctif (won't fix) |
| `libgcc-s1` | 14.2.0-19 | CVE-2026-95619 | High | aucun correctif (won't fix) |
| `libssl3t64` | 3.5.10-1~deb13u1 | CVE-2026-121481 | Medium | aucun correctif (won't fix) |
| `libssl3t64` | 3.5.10-1~deb13u1 | CVE-2026-95690 | Medium | aucun correctif (won't fix) |
| `python` | 3.15.3 | CVE-2026-103995 | Low | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-107784 | Medium | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-115559 | Medium | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-115791 | Medium | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-116566 | Medium | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-147483 | Medium | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-16052 | Low | corrigé seulement en 3.16.0 (non publiée) |
| `python` | 3.15.3 | CVE-2026-19552 | Negligible | corrigé seulement en 3.16.0a2 (non publiée) |

## Conséquences
- (+) CI verte sans affaiblir le seuil ; l'inventaire et le scan restent exhaustifs.
- (−) 28 CVE connues restent présentes dans l'image jusqu'à publication des correctifs.
- **Avant le 2027-01-18 :** renouveler le scan ; supprimer chaque exception devenue inutile ;
  pour celles qui restent, faire l'analyse d'atteignabilité et produire un document VEX joint à
  la release (ADR-0009 §3), ou remplacer le composant. Une prolongation exige un nouvel ADR.

## Amendement 1 (2026-12-24) — CVE-2026-120664, OpenSSL

- **Statut :** proposé, à valider avec la PR #11
- **Expiration :** 2027-01-18, comme les autres exceptions

| Paquet | Version | CVE | Gravité | Correctif |
|---|---|---|---|---|
| `libssl3t64` | 3.5.10-1~deb13u1 | CVE-2026-120664 | High | aucun correctif (won't fix) |

Constat publié le 2026-12-22 ; il fait échouer `container-scan` sur `main` et sur les PR. L'exception
suit les règles ci-dessus : version exacte, date, seuil du scan inchangé. Elle porte à 29 le nombre
d'exceptions. Contrairement aux 28 premières, celle-ci a été analysée.

**Le défaut** (fiche OSV `DEBIAN-CVE-2026-120664`) : vérifier une chaîne de certificats dont le
certificat final porte une extension RFC 3779 invalide peut occuper le processeur jusqu'à une minute
environ. Ni corruption ni fuite de mémoire ; la chaîne est refusée à la fin. Il faut que
l'application ait installé un rappel de vérification qui **accepte les erreurs** de certificat,
configuration déconseillée par OpenSSL.

**Exposition de fwaudit** (relevée dans le code et les dépendances d'exécution) :
- le code de l'application n'utilise pas le module `ssl` ; le TLS des utilisateurs est terminé par
  nginx, hors de cette image ;
- le module `ssl` de Python n'offre pas de rappel de vérification de certificat ;
- la seule connexion TLS possible est celle vers PostgreSQL, par `psycopg-binary`, qui embarque sa
  propre copie d'OpenSSL et n'utilise pas `libssl3t64`.

**Conclusion :** aucun chemin vers le défaut n'a été trouvé dans `libssl3t64`. C'est une lecture du
code, pas un essai d'exploitation.

**Limite :** le scan ne signale pas la copie d'OpenSSL embarquée par `psycopg-binary`
(3.5.10 également, donc concernée). La configuration d'exemple joint PostgreSQL par une socket locale,
sans TLS. Sinon, le défaut n'y serait atteignable que par un serveur PostgreSQL malveillant, et si `libpq` acceptait les erreurs
de certificat, ce que son code source n'a pas permis de confirmer ici (non consulté). À traiter dans
l'analyse prévue avant le 2027-01-18.
