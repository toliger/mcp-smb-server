import pytest

from mcp_smb.paths import PathError, PathPolicy, normalize

POLICY = PathPolicy([
    r"//fs01\.corp\.local/partage(/.*)?",
    r"//fs01\.corp\.local/projets/[A-Za-z0-9_-]+(/.*)?",
])


@pytest.mark.parametrize("raw, canonical", [
    (r"\\fs01.corp.local\partage\a\b.txt", "//fs01.corp.local/partage/a/b.txt"),
    ("//FS01.Corp.Local/partage//a/", "//fs01.corp.local/partage/a"),
    ("//fs01.corp.local/partage", "//fs01.corp.local/partage"),
])
def test_normalize(raw, canonical):
    assert normalize(raw).canonical == canonical


def test_smb_path():
    assert normalize("//fs01.corp.local/partage/a/b.txt").smb_path == "\\a\\b.txt"


@pytest.mark.parametrize("raw", [
    "",
    "fs01.corp.local/partage",
    "/fs01.corp.local/partage",
    "///fs01.corp.local/partage",
    "//fs01.corp.local",
    "//fs01/partage/x",                       # nom court
    "//10.0.0.5/partage/x",                   # IP
    "//fs01.corp.local/partage/../rh",
    "//fs01.corp.local/partage/./x",
    "//fs01.corp.local/partage/x/..",
    "//fs01.corp.local/partage/f.txt:secret",  # flux NTFS
    "//fs01.corp.local/partage/*",
    "//fs01.corp.local/partage/a?b",
    "//fs01.corp.local/partage/a\x00b",
    "//fs01.corp.local/partage/rh.",
    "//fs01.corp.local/partage/rh ",
    "//fs01.corp.local/partage/PRIVAT~1",
    "//fs01.corp.local/partage/PRIVAT~1.TXT",
])
def test_normalize_rejects(raw):
    with pytest.raises(PathError):
        normalize(raw)


@pytest.mark.parametrize("raw", [
    "//fs01.corp.local/partage",
    "//fs01.corp.local/partage/a/b.txt",
    "//FS01.CORP.LOCAL/Partage/A",
    "//fs01.corp.local/projets/proj-1",
    "//fs01.corp.local/projets/proj_1/sous/dossier",
])
def test_policy_allows(raw):
    POLICY.check(raw)


@pytest.mark.parametrize("raw", [
    "//fs01.corp.local/partage2",              # préfixe seulement : fullmatch exigé
    "//fs01.corp.local/rh/public",
    "//fs01.corp.local/projets",
    "//fs01.corp.local/projets/a.b",
    "//fs02.corp.local/partage",
    "//fs01.corp.local.evil.com/partage",
    "//fs01.corp.local/partage/../rh",
])
def test_policy_denies(raw):
    with pytest.raises(PathError):
        POLICY.check(raw)


def test_invalid_regex():
    with pytest.raises(ValueError):
        PathPolicy(["//fs01(.corp"])


def test_child_checks_segment():
    base = normalize("//fs01.corp.local/partage")
    assert base.child("x").canonical == "//fs01.corp.local/partage/x"
    with pytest.raises(PathError):
        base.child("..")
