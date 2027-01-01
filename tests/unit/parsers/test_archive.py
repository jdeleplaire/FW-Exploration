"""Lecture bornée des archives et masquage des secrets."""

import gzip
import io
import json
import tarfile

import pytest

from fwaudit.core.errors import ValidationError
from fwaudit.parsers import archive as module
from fwaudit.parsers.archive import Bundle, is_archive

KEY = bytes(range(32))
SECRET_KEYS = {"password": "password", "shared-secret": "shared_secret", "secret": "shared_secret"}


def archive(files: dict[str, bytes], mode: str = "w:gz") -> bytes:
    """Archive tar en mémoire."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as target:  # type: ignore[call-overload]
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            target.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def load(data: bytes, name: str, key: bytes) -> Bundle:
    return module.load(data, name, key, SECRET_KEYS)


def _single(info: tarfile.TarInfo) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as target:
        target.addfile(info)
    return buffer.getvalue()


def test_json_files_are_loaded_and_others_listed() -> None:
    data = archive({"a/index.json": b"\xef\xbb\xbf[1]", "a/page.html": b"<html>"})
    assert is_archive(data)
    bundle = load(data, "x.tar.gz", KEY)
    assert [(f.name, f.value) for f in bundle.files] == [("a/index.json", [1])]
    assert bundle.ignored == ["a/page.html"]


def test_plain_tar_and_directories() -> None:
    assert load(archive({"a.json": b"{}"}, "w"), "x.tar", KEY).files[0].value == {}
    info = tarfile.TarInfo("dossier")
    info.type = tarfile.DIRTYPE
    with pytest.raises(ValidationError, match="sans document JSON"):
        load(_single(info), "x.tar.gz", KEY)


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_links_and_special_files_are_refused(kind: bytes) -> None:
    info = tarfile.TarInfo("a.json")
    info.type = kind
    info.linkname = "/etc/passwd"
    with pytest.raises(ValidationError, match="lien ou fichier spécial"):
        load(_single(info), "x", KEY)


@pytest.mark.parametrize("name", ["../a.json", "/a.json", "b/../../a.json", "..\\a.json"])
def test_escaping_paths_are_refused(name: str) -> None:
    with pytest.raises(ValidationError, match="chemin sortant"):
        load(archive({name: b"{}"}), "x", KEY)


def test_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "MAX_FILES", 2)
    with pytest.raises(ValidationError, match="plus de 2 entrées"):
        load(archive({f"{i}.json": b"{}" for i in range(3)}), "x", KEY)
    plain = archive({"a.json": b" " * 4096 + b"{}"}, "w")
    monkeypatch.setattr(module, "MAX_TOTAL_BYTES", 1024)
    with pytest.raises(ValidationError, match="trop volumineux"):
        load(plain, "x", KEY)


def test_compression_bomb_is_refused() -> None:
    bomb = gzip.compress(b"\0" * (module.RATIO_FREE_BYTES + 3 * module.CHUNK))
    with pytest.raises(ValidationError, match="taux de compression"):
        load(bomb, "x", KEY)


def test_damaged_archives() -> None:
    good = archive({"a.json": json.dumps(list(range(3000))).encode()})
    with pytest.raises(ValidationError, match="tronquée"):
        load(good[: len(good) // 2], "x", KEY)
    with pytest.raises(ValidationError, match="gzip illisible"):
        load(b"\x1f\x8b" + b"\xff" * 40, "x", KEY)
    with pytest.raises(ValidationError, match="tar illisible"):
        load(gzip.compress(b"pas une archive" * 100), "x", KEY)


@pytest.mark.parametrize("content", [b"{", b"\xff\xfe", b'{"a": NaN}', b"[" * 200_000])
def test_invalid_json(content: bytes) -> None:
    with pytest.raises(ValidationError, match="JSON invalide"):
        load(content, "x.json", KEY)


def test_secrets_are_masked_at_load() -> None:
    value = {"a": [{"shared-secret": "NotARealSecret", "password": ""}], "secret": {"b": 1}}
    loaded = load(json.dumps(value).encode(), "x.json", KEY).files[0].value
    assert "NotARealSecret" not in json.dumps(loaded)
    assert loaded["a"][0]["shared-secret"].startswith("FWAUDIT-SECRET-REF:")
    assert loaded["a"][0]["password"] == "" and loaded["secret"] == {"b": 1}


def test_lone_surrogates_are_replaced() -> None:
    loaded = load(b'{"n": "a\\ud800"}', "x.json", KEY).files[0].value
    assert loaded["n"].encode("utf-8") == b"a?"
