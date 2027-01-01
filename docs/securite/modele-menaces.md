# Modèle de menaces

Proposé le 2027-01-01 (phase 0 de la refonte), révisé en phase 1. À réviser à chaque phase qui ajoute un flux.
Architecture : `docs/PLAN.md`, § 2.

## Actifs
| Actif | Sensibilité |
|---|---|
| Configurations importées, modèle et copies de travail (plan du filtrage) | critique |
| Secrets des configurations : hashes, clés, PSK, communautés SNMP | critique |
| Clé maîtresse, clé privée TLS, clé de signature (hors application) | critique |
| Commandes set et rapports exportés | élevée |
| Comptes, secrets TOTP, sessions ; journal d'audit | élevée |

## Frontières de confiance
F1 navigateur → web ; F2 fichier importé → worker ; F3 web et worker → volume ; F4 paquet hors ligne → hôte ;
F5 hôte → conteneurs.

## Menaces et mesures
| N° | Menace | Mesures | Phase |
|---|---|---|---|
| M1 | Mot de passe deviné ou réutilisé | Argon2id, TOTP, limitation des tentatives par compte et adresse, aucun mot de passe par défaut | 1 |
| M2 | Vol de session, CSRF | TLS, cookie `Secure`, `HttpOnly`, `SameSite=Strict`, expiration, jeton CSRF, contrôle d'origine | 1 |
| M3 | Accès au projet d'un autre, élévation de rôle | contrôle serveur sur chaque route, projet invisible = introuvable, matrice rôles × routes testée | 1 |
| M4 | XSS par un nom d'objet importé | échappement Jinja2, CSP limitée aux fichiers locaux, sans code en ligne, HTMX sans `eval` ni `hx-on` (gabarits testés), réponses HTMX échappées | 1, 3 |
| M5 | XXE, expansion d'entités, XML géant | DTD refusée, entités non résolues, bornes de taille, profondeur et nombre | 2 |
| M6 | Archive piégée : traversée, lien, bombe | lecture en mémoire sans extraction, noms et types filtrés, bornes de taille, nombre et taux, en-têtes d'extension bornés ; rien n'est décompressé côté web | 2 |
| M7 | Fichier hostile qui épuise ou fait tomber l'analyseur | worker séparé, sans réseau, limites du conteneur, délai coopératif, échec sans nouvel essai | 1, 2 |
| M8 | Faille d'une bibliothèque native (lxml) exploitée par un import | même isolement, lecture seule, aucune capacité, CVE suivies. Le worker a accès à la base et à la clé : voir les risques résiduels | 1, 2 |
| M9 | Fuite de secret dans l'interface, les logs, un export ou une preuve | remplacement dès la lecture, modèle sans secret, test de fuite sur toutes les sorties avec secrets témoins | 2, 6 |
| M10 | Vol du volume ou d'une sauvegarde | fichiers sources chiffrés en AES-256-GCM, sauvegardes entièrement chiffrées, clé hors volume et jamais sauvegardée avec, disque chiffré recommandé | 1, 7 |
| M11 | Injection de formule dans CSV ou Excel | préfixe neutralisant, cellules Excel écrites en texte | 6 |
| M12 | Injection dans une commande set par un nom piégé | valeur toujours entre guillemets sauf mot simple ; contrôle, caractère invisible, guillemet, « ? » et secret jamais écrits : note à la place ; « à relire avant application » | 5 |
| M13 | Correctif erroné qui ouvre du trafic | diff, réanalyse, retour arrière, aucune écriture vers un équipement | 5 |
| M14 | Résultat d'audit trompeur : élément ignoré, règle masquée à tort | élément inconnu signalé, état « indéterminé », couverture affichée, références « à vérifier » | 2, 4 |
| M15 | Audit détourné par une exception abusive | motif et date de fin obligatoires, auteur journalisé, exceptions comptées à part | 4 |
| M16 | Action contestée, journal altéré | journal chaîné par empreinte, en ajout seul, sans secret | 1 |
| M17 | Fuite par appel sortant ou ressource externe | aucune ressource externe, worker sans réseau, test réseau coupé, règle sortante sur l'hôte | 1 |
| M18 | Dépendance, image ou paquet de mise à jour compromis | empreintes verrouillées, scan bloquant, SBOM, actions épinglées par SHA, paquet signé hors ligne, clé absente du dépôt et de la CI | 1, 7 |
| M19 | Évasion du conteneur | non-root, rootless possible, lecture seule, `cap_drop: ALL`, `no-new-privileges`, pas de socket Docker | 1 |
| M20 | Alerte ou blocage EDR | un processus par conteneur, aucun enfant, `/tmp` en `noexec`, processus, ports, volumes et digest documentés | 1, 7 |
| M21 | Donnée réelle commitée | `.gitignore`, gitleaks, hook de détection, `docs/ref/` hors Git | 0 |

## Hypothèses et risques résiduels
- Sans relais devant l'application, des connexions lentes peuvent occuper les 100 places : exposer à un réseau maîtrisé.
- L'administrateur de l'hôte est de confiance : il peut lire la base et la clé.
- L'administrateur de l'application voit tous les projets, par choix ; ses accès sont journalisés.
- La base contient adresses et règles en clair ; sa protection au repos repose sur le disque chiffré.
- **Recul par rapport à l'ancienne conception :** un sous-processus ne recevait ni la base ni la clé
  maîtresse. Le worker les détient. C'est le prix de l'interdiction des sous-processus ; l'absence de réseau
  limite l'exfiltration.
- L'exactitude des constats dépend de la configuration fournie et des référentiels déposés.
