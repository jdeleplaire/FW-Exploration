"""Tests du durcissement déclaré dans les fichiers de déploiement et de CI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE: dict[str, Any] = yaml.safe_load(
    (ROOT / "deploy" / "docker" / "compose.yaml").read_text(encoding="utf-8")
)
DOCKERFILE = (ROOT / "deploy" / "docker" / "Dockerfile").read_text(encoding="utf-8")
SECURITY_CI = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", ["web", "worker"])
def test_services_are_hardened(name: str) -> None:
    service = COMPOSE["services"][name]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert "cap_add" not in service and "privileged" not in service
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["user"] == "10001:10001"
    assert service["pull_policy"] == "never"
    assert all({"noexec", "nosuid", "nodev"} <= set(t.split(",")) for t in service["tmpfs"])
    assert service["volumes"] == ["data:/data"]  # ni socket Docker, ni répertoire de l'hôte
    assert {"mem_limit", "cpus", "pids_limit"} <= set(service)


def test_only_two_services_and_worker_is_isolated() -> None:
    assert set(COMPOSE["services"]) == {"web", "worker"}
    worker = COMPOSE["services"]["worker"]
    assert worker["network_mode"] == "none"
    assert "ports" not in worker
    assert worker["secrets"] == ["fwaudit_master_key"]


def test_web_network_has_no_way_out() -> None:
    options = COMPOSE["networks"]["default"]["driver_opts"]
    assert options == {"com.docker.network.bridge.enable_ip_masquerade": "false"}


def test_package_is_published_only_after_a_clean_scan() -> None:
    steps = yaml.safe_load(SECURITY_CI)["jobs"]["container-scan"]["steps"]
    upload = next(s for s in steps if s.get("with", {}).get("name") == "paquet")
    assert "if" not in upload  # donc seulement si toutes les étapes, scan compris, ont réussi
    assert all("continue-on-error" not in step for step in steps)


def test_image_is_pinned_and_minimal() -> None:
    sources = [line.split()[1] for line in DOCKERFILE.splitlines() if line.startswith("FROM ")]
    assert "@sha256:" in sources[0]
    assert sources[1:] == ["scratch"]
    assert "USER 10001:10001" in DOCKERFILE


def test_scan_blocks_high_without_exception() -> None:
    assert "--fail-on high" in SECURITY_CI
    assert "ignore" not in SECURITY_CI
    assert not list(ROOT.glob("**/.grype.y*ml")) and not list(ROOT.glob("deploy/**/grype.y*ml"))
