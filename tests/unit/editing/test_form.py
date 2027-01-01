"""Formulaire d'une règle : une valeur non touchée reste exactement celle d'origine."""

from __future__ import annotations

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.editing import form
from fwaudit.explore.present import MASKED
from fwaudit.model.draft import RuleDraft
from fwaudit.model.policy import RuleType
from fwaudit.model.secrets import MARKER_PREFIX

SECRET = f"clé {MARKER_PREFIX}0123456789abcdef"
RULE = RuleDraft(
    name="nom\nsur deux lignes",
    action="reset-server",
    sources=("net a", "net\nb", SECRET),
    tags=("  bordée ",),
    comment=f"ligne 1\r\nligne 2 {SECRET}",
    log_profile="siem",
    rule_type=RuleType.INTRAZONE,
    negate_source=True,
)


def sent(draft: RuleDraft, **changes: object) -> dict[str, object]:
    """Valeurs renvoyées par un navigateur, qui écrit les fins de ligne CRLF."""
    values = form.values(draft)
    return {
        k: v.replace("\r\n", "\n").replace("\n", "\r\n") if isinstance(v, str) else v
        for k, v in values.items()
    } | changes


def test_untouched_form_changes_nothing() -> None:
    values = form.values(RULE)
    assert MARKER_PREFIX not in str(values) and MASKED in values["sources"]
    assert form.read(sent(RULE), RULE) == RULE


def test_changed_list_keeps_the_other_values() -> None:
    plain = RULE.model_copy(update={"sources": ("net a", SECRET)})
    values = form.values(plain)
    changed = form.read(sent(plain, sources=f"{values['sources']}\r\n\r\n 192.0.2.1 "), plain)
    assert changed.sources == ("net a", SECRET, "192.0.2.1")
    assert changed.differences(plain) == ["sources"]


def test_empty_values() -> None:
    emptied = form.read(
        sent(RULE, sources=" ", tags="", comment="", log_profile="", name="", negate_source=False),
        RULE,
    )
    assert emptied.sources == ("any",) and emptied.tags == ()
    assert emptied.comment is None and emptied.log_profile is None
    assert emptied.name == "" and not emptied.negate_source


def test_unknown_scope_is_refused() -> None:
    with pytest.raises(ValidationError, match="Portée"):
        form.read(sent(RULE, rule_type="ailleurs"), RULE)
