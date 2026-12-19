"""Constantes propres à chaque constructeur, partagées par son parseur et son renderer.

Ce paquet ne contient **que des données** (clés d'extension, objets prédéfinis documentés) : il
permet au parseur et au renderer d'un même constructeur de s'accorder sans s'importer
mutuellement, la conversion passant toujours par le NIR (ADR-0004).
"""
