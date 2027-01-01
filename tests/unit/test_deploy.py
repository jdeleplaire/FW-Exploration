"""Tests du durcissement déclaré dans les fichiers de déploiement et de CI."""

from __future__ import annotations

import re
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


def quadlet(name: str) -> dict[str, list[str]]:
    """Clés du conteneur Quadlet ``name``, avec toutes leurs valeurs."""
    keys: dict[str, list[str]] = {}
    for line in (ROOT / "deploy" / "podman" / name).read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator and not line.startswith("#"):
            keys.setdefault(key, []).append(value)
    return keys


@pytest.mark.parametrize("name", ["web", "worker", "sauvegarde"])
def test_podman_services_are_hardened(name: str) -> None:
    keys = quadlet(f"fwaudit-{name}.container")
    assert (keys["User"], keys["Group"], keys["Pull"]) == (["10001"], ["10001"], ["never"])
    assert keys["ReadOnly"] == keys["NoNewPrivileges"] == ["true"]
    assert keys["DropCapability"] == ["all"] and "AddCapability" not in keys
    assert all({"noexec", "nosuid", "nodev"} <= set(t.split(",")) for t in keys["Tmpfs"])
    assert keys["Network"] == (["fwaudit.network"] if name == "web" else ["none"])
    assert not any("privileged" in args or ".sock" in args for args in keys.get("PodmanArgs", []))


def test_deploy_script_stays_offline_and_rootless() -> None:
    """Ni téléchargement ni fichier temporaire ; Podman n'est lancé que par le compte dédié."""
    path = ROOT / "deploy" / "podman" / "deployer.sh"
    lines = [line.split("#")[0].strip() for line in path.read_text(encoding="utf-8").splitlines()]
    text = "\n".join(lines)
    assert not any(word in text for word in ("curl", "wget", "podman pull", "mktemp"))
    commands = [line for line in lines if re.search(r"\bpodman (run|load|exec|unshare) ", line)]
    assert commands
    for line in commands:
        assert re.search(r"\buser podman |^echo |\(podman exec ", line), line


def test_podman_matches_compose() -> None:
    """Mêmes limites que sous Docker, et réseau sans sortie."""
    assert quadlet("fwaudit.network")["Internal"] == ["true"]
    for name in ("web", "worker"):
        service = COMPOSE["services"][name]
        limits = (
            f"--memory={service['mem_limit']} --cpus={service['cpus']} "
            f"--pids-limit={service['pids_limit']}"
        )
        assert limits in quadlet(f"fwaudit-{name}.container")["PodmanArgs"]


def test_image_is_pinned_and_minimal() -> None:
    sources = [line.split()[1] for line in DOCKERFILE.splitlines() if line.startswith("FROM ")]
    assert "@sha256:" in sources[0]
    assert sources[1:] == ["scratch"]
    assert "USER 10001:10001" in DOCKERFILE


def test_scan_blocks_high_without_exception() -> None:
    assert "--fail-on high" in SECURITY_CI
    assert "ignore" not in SECURITY_CI
    assert not list(ROOT.glob("**/.grype.y*ml")) and not list(ROOT.glob("deploy/**/grype.y*ml"))
