"""Parseurs Check Point : politique (Management API) et système Gaia (ADR-0017)."""

from fwaudit.parsers.checkpoint.gaia import GaiaParser
from fwaudit.parsers.checkpoint.parser import CheckpointParser

__all__ = ["CheckpointParser", "GaiaParser"]
