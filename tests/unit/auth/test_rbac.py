"""Tests exhaustifs du contrôle d'accès par rôle et par projet."""

import pytest

from fwaudit.auth.rbac import (
    GLOBAL_PERMISSIONS,
    Permission,
    Role,
    RoleBinding,
    has_permission,
    visible_projects,
)

OWN, OTHER = 1, 2
EXPECTED = {
    Role.AUDITOR: {
        Permission.CONFIG_VIEW,
        Permission.CONFIG_IMPORT,
        Permission.CONFIG_EXPORT,
        Permission.CONFIG_EDIT,
        Permission.CONFIG_DELETE,
        Permission.AUDIT_RUN,
        Permission.REPORT_EXPORT,
    },
    Role.READER: {Permission.CONFIG_VIEW, Permission.REPORT_EXPORT},
}


def test_admin_can_do_everything_everywhere() -> None:
    admin = [RoleBinding(Role.ADMIN, None)]
    assert all(has_permission(admin, perm, OWN) for perm in Permission)
    assert all(has_permission(admin, perm) for perm in GLOBAL_PERMISSIONS)


@pytest.mark.parametrize("role", EXPECTED)
@pytest.mark.parametrize("permission", Permission)
def test_project_roles(role: Role, permission: Permission) -> None:
    bindings = [RoleBinding(role, OWN)]
    assert has_permission(bindings, permission, OWN) is (permission in EXPECTED[role])
    assert not has_permission(bindings, permission, OTHER)


def test_project_permission_requires_project() -> None:
    with pytest.raises(ValueError, match="exige un projet"):
        has_permission([RoleBinding(Role.READER, OWN)], Permission.CONFIG_VIEW)


def test_binding_consistency() -> None:
    with pytest.raises(ValueError, match="global"):
        RoleBinding(Role.ADMIN, OWN)
    with pytest.raises(ValueError, match="global"):
        RoleBinding(Role.READER, None)


def test_visible_projects() -> None:
    bindings = [RoleBinding(Role.READER, OWN), RoleBinding(Role.AUDITOR, OTHER)]
    assert visible_projects(bindings, Permission.CONFIG_VIEW) == {OWN, OTHER}
    assert visible_projects(bindings, Permission.CONFIG_IMPORT) == {OTHER}
    assert visible_projects([RoleBinding(Role.ADMIN, None)], Permission.CONFIG_IMPORT) is None
    assert visible_projects([], Permission.CONFIG_VIEW) == frozenset()
