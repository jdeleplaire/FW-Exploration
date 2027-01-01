"""Ressources servies au navigateur : HTMX d'origine, gabarits sans code en ligne."""

import hashlib
import json
import re
from pathlib import Path

WEB = Path("src/fwaudit/web")
# Fichier dist/htmx.min.js du paquet npm htmx.org 2.0.11, dont l'empreinte publiée a été vérifiée.
HTMX_SHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"


def test_htmx_is_the_published_file() -> None:
    content = (WEB / "static" / "htmx.min.js").read_bytes()
    assert hashlib.sha256(content.rstrip(b"\n")).hexdigest() == HTMX_SHA256


def test_embedded_sbom_describes_the_served_file() -> None:
    content = (WEB / "static" / "htmx.min.js").read_bytes()
    (component,) = json.loads(Path("deploy/sbom-embarque.json").read_text())["components"]
    assert component["hashes"][0]["content"] == hashlib.sha256(content).hexdigest()
    assert f'version:"{component["version"]}"'.encode() in content
    assert component["purl"] == f"pkg:npm/{component['name']}@{component['version']}"


def test_templates_have_no_inline_code_nor_remote_resource() -> None:
    forbidden = re.compile(
        r"\son[a-z]+\s*=|hx-on|hx-vals|hx-vars|hx-headers|\sstyle\s*=|<style|javascript:|"
        r"(?:src|href|action|hx-get)\s*=\s*[\"'](?:https?:)?//|\|\s*safe|"
        r"<script(?! src=\"/static/)",
        re.IGNORECASE,
    )
    for path in WEB.glob("templates/**/*.html"):
        assert not forbidden.search(path.read_text(encoding="utf-8")), path


def test_htmx_is_configured_without_eval() -> None:
    for path in WEB.glob("templates/**/*.html"):
        text = path.read_text(encoding="utf-8")
        if "htmx.min.js" not in text:
            continue
        match = re.search(r"name=\"htmx-config\" content='([^']+)'", text)
        assert match, path
        config = json.loads(match.group(1))
        assert config["allowEval"] is False and config["allowScriptTags"] is False
        assert config["selfRequestsOnly"] is True
        assert config["historyCacheSize"] == 0  # aucune configuration gardée par le navigateur
        # Un filtre « [..] » dans hx-trigger serait évalué comme du code.
        assert not re.search(r"hx-trigger=\"[^\"]*\[", text)
