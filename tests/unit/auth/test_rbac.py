"""Tests exhaustifs du RBAC par périmètre."""

import pytest

from fwaudit.auth.rbac import (
    GLOBAL_PERMISSIONS,
    ROLE_PERMISSIONS,
    Permission,
    Role,
    RoleBinding,
    covers,
    has_permission,
    is_valid_path,
    visible_perimeters,
)

CLIENT = "/1/"
SITE = "/1/2/"
PROJECT = "/1/2/3/"
OTHER_CLIENT = "/4/"


def test_admin_is_global_and_has_no_business_permission() -> None:
    admin = [RoleBinding(Role.ADMIN, None)]
    for perm in GLOBAL_PERMISSIONS:
        assert has_permission(admin, perm)
    for perm in set(Permission) - GLOBAL_PERMISSIONS:
        assert not has_permission(admin, perm, PROJECT)


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.ADMIN])
def test_business_roles_match_matrix_on_own_perimeter(role: Role) -> None:
    bindings = [RoleBinding(role, SITE)]
    for perm in set(Permission) - GLOBAL_PERMISSIONS:
        expected = perm in ROLE_PERMISSIONS[role]
        assert has_permission(bindings, perm, SITE) is expected
        assert has_permission(bindings, perm, PROJECT) is expected  # héritage descendant
        assert not has_permission(bindings, perm, CLIENT)  # pas de remontée
        assert not has_permission(bindings, perm, OTHER_CLIENT)  # cloisonnement
    for perm in GLOBAL_PERMISSIONS:
        assert not has_permission(bindings, perm)


def test_business_permission_requires_perimeter() -> None:
    with pytest.raises(ValueError, match="exige un périmètre"):
        has_permission([RoleBinding(Role.READER, CLIENT)], Permission.CONFIG_VIEW)


def test_binding_consistency() -> None:
    with pytest.raises(ValueError, match="global"):
        RoleBinding(Role.ADMIN, CLIENT)
    with pytest.raises(ValueError, match="global"):
        RoleBinding(Role.READER, None)
    with pytest.raises(ValueError, match="invalide"):
        RoleBinding(Role.READER, "/1/2/3/4/")


@pytest.mark.parametrize(
    ("path", "valid"),
    [("/1/", True), ("/1/2/3/", True), ("1/", False), ("/0/", False), ("/a/", False), ("/", False)],
)
def test_path_validation(path: str, valid: bool) -> None:
    assert is_valid_path(path) is valid


def test_covers_is_prefix_on_segments() -> None:
    assert covers("/3/", "/3/7/")
    assert not covers("/3/", "/31/")


def test_visible_perimeters_deduplicates() -> None:
    bindings = [
        RoleBinding(Role.READER, PROJECT),
        RoleBinding(Role.AUDITOR, CLIENT),
        RoleBinding(Role.READER, OTHER_CLIENT),
        RoleBinding(Role.APPROVER, "/9/"),
    ]
    assert visible_perimeters(bindings, Permission.CONFIG_IMPORT) == [CLIENT]
    assert visible_perimeters(bindings, Permission.CONFIG_VIEW) == [CLIENT, OTHER_CLIENT, "/9/"]
