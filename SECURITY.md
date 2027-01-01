# Politique de sécurité

## Signaler une vulnérabilité
Ne pas ouvrir d'issue publique. Utiliser **GitHub → Security → Report a vulnerability**
(signalement privé) ou contacter directement le mainteneur.

## Engagements du projet
- Aucune CVE haute ou critique, image et paquets système compris, sans exception possible (Grype, bloquant en CI).
- Aucune CVE connue dans les bibliothèques Python, tout niveau (`pip-audit`, bloquant en CI).
- SBOM CycloneDX, liste des licences et rapport de scan daté produits à chaque exécution de la CI.
- Scan quotidien des dépendances ; correctif publié sous forme de paquet de mise à jour signé.
- Aucune donnée réelle dans le dépôt ; secrets détectés par gitleaks avant commit et en CI.

## Clé de signature des mises à jour
La clé privée Ed25519 n'est **jamais** stockée dans le dépôt ni sur un poste de développement connecté
de manière permanente. Sa gestion (génération, stockage, rotation, révocation) sera décrite avec le paquet hors ligne (phase 7).
