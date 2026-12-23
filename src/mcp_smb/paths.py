"""Normalisation des chemins UNC et liste blanche de regex.

Un chemin est d'abord ramené à une forme canonique unique :

    //serveur.fqdn/partage/dossier/fichier

puis comparé (re.fullmatch, insensible à la casse) aux regex de la liste
blanche. Tout chemin qui ne se normalise pas proprement, ou qui ne correspond
à aucune regex, est refusé.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Caractères interdits dans un segment : contrôle, jokers SMB (qui seraient
# interprétés par listPath), séparateur de flux NTFS ':' et caractères
# réservés par Windows.
_FORBIDDEN_CHARS = re.compile(r'[\x00-\x1f\x7f*?<>|":]')
# Noms courts 8.3 (ex. PRIVAT~1) : ils désignent un autre nom long que celui
# testé par la liste blanche.
_SHORT_NAME = re.compile(r"^[^.~]{1,6}~\d+(\.[^.]{0,3})?$")
_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_MAX_PATH = 4096


class PathError(ValueError):
    """Chemin invalide ou non autorisé."""


@dataclass(frozen=True)
class UncPath:
    server: str
    share: str
    parts: tuple[str, ...]

    @property
    def canonical(self) -> str:
        return "/".join(("/", self.server, self.share, *self.parts))

    @property
    def smb_path(self) -> str:
        """Chemin relatif au partage, au format attendu par impacket (\\a\\b)."""
        return "\\" + "\\".join(self.parts)

    @property
    def name(self) -> str:
        return self.parts[-1] if self.parts else self.share

    def child(self, name: str) -> "UncPath":
        _check_segment(name)
        return UncPath(self.server, self.share, (*self.parts, name))

    @property
    def parent(self) -> "UncPath":
        if not self.parts:
            raise PathError("la racine d'un partage n'a pas de parent")
        return UncPath(self.server, self.share, self.parts[:-1])


def _check_segment(segment: str) -> None:
    if segment in (".", ".."):
        raise PathError("les segments '.' et '..' sont interdits")
    if _FORBIDDEN_CHARS.search(segment):
        raise PathError(f"caractère interdit dans le segment {segment!r}")
    if segment != segment.rstrip(". "):
        # Windows supprime les points et espaces finaux : 'rh.' désigne 'rh'.
        raise PathError(f"segment terminé par un point ou un espace : {segment!r}")
    if _SHORT_NAME.match(segment):
        raise PathError(f"nom court 8.3 refusé : {segment!r}")


def normalize(raw: str) -> UncPath:
    """Convertit un chemin UNC (\\\\srv\\share\\x ou //srv/share/x) en UncPath."""
    if not isinstance(raw, str) or not raw:
        raise PathError("chemin vide")
    if len(raw) > _MAX_PATH:
        raise PathError("chemin trop long")

    path = raw.replace("\\", "/")
    if not path.startswith("//") or path.startswith("///"):
        raise PathError("chemin UNC attendu : //serveur/partage/...")

    segments = [s for s in path[2:].split("/") if s != ""]
    if len(segments) < 2:
        raise PathError("le chemin doit contenir au moins //serveur/partage")

    server = segments[0].lower()
    if not _HOSTNAME.match(server):
        raise PathError("le serveur doit être un nom DNS pleinement qualifié (pas d'IP ni de nom court)")
    if re.fullmatch(r"[0-9.]+", server):
        raise PathError("adresse IP refusée : utiliser le FQDN du SPN cifs/")

    for segment in segments[1:]:
        _check_segment(segment)
    return UncPath(server=server, share=segments[1], parts=tuple(segments[2:]))


class PathPolicy:
    """Liste blanche de regex sur les chemins canoniques."""

    def __init__(self, patterns: list[str]):
        compiled = []
        for pattern in patterns:
            try:
                compiled.append(re.compile(pattern, re.IGNORECASE))
            except re.error as exc:
                raise ValueError(f"regex invalide dans allowed_paths : {pattern!r} ({exc})") from exc
        self._patterns = tuple(compiled)

    @property
    def patterns(self) -> tuple[str, ...]:
        return tuple(p.pattern for p in self._patterns)

    def is_allowed(self, path: UncPath) -> bool:
        canonical = path.canonical
        return any(p.fullmatch(canonical) for p in self._patterns)

    def check(self, raw: str) -> UncPath:
        """Normalise puis vérifie le chemin ; lève PathError s'il est refusé."""
        path = normalize(raw)
        if not self.is_allowed(path):
            raise PathError(f"accès refusé par la liste blanche : {path.canonical}")
        return path
