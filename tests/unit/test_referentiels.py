"""Les PDF rediffusés sont exactement ceux du catalogue, non modifiés."""

import hashlib
import re
from pathlib import Path

CATALOG = Path(__file__).parents[2] / "docs" / "referentiels"


def test_stored_documents_match_the_catalog() -> None:
    text = (CATALOG / "README.md").read_text(encoding="utf-8")
    listed = dict(re.findall(r"^\| \[([^]]+\.pdf)\]\(\1\) \| `([0-9a-f]{64})` \|$", text, re.M))
    stored = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in CATALOG.glob("*.pdf")}
    assert len(listed) == 6
    assert stored == listed
