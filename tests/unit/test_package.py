"""Tests de base du paquet ``fwaudit``."""

import re

import fwaudit


def test_version_is_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", fwaudit.__version__)
