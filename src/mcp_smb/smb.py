"""Opérations SMB exécutées avec le ticket Kerberos délégué de l'utilisateur.

Une connexion SMB par appel d'outil : simple, sans partage d'état entre
utilisateurs. Toutes les fonctions sont bloquantes (impacket est synchrone) et
doivent être appelées depuis un thread.
"""

from __future__ import annotations

import io
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

from impacket.smbconnection import SMBConnection, SessionError

from .config import SmbConfig
from .kerberos import ServiceTicket
from .paths import UncPath


class SmbError(Exception):
    pass


class TooLargeError(SmbError):
    pass


@dataclass(frozen=True)
class Entry:
    path: str
    name: str
    is_dir: bool
    size: int
    modified: str


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _describe(exc: SessionError) -> str:
    try:
        return exc.getErrorString()[0]
    except Exception:  # noqa: BLE001
        return str(exc)


@contextmanager
def connect(server: str, ticket: ServiceTicket, cfg: SmbConfig) -> Iterator[SMBConnection]:
    try:
        conn = SMBConnection(server, server, timeout=cfg.timeout_seconds)
        conn.kerberosLogin(ticket.client_name, "", ticket.client_realm,
                           TGS=ticket.as_tgs(), useCache=False)
    except SessionError as exc:
        raise SmbError(f"ouverture de session SMB refusée sur {server} : {_describe(exc)}") from exc
    except OSError as exc:
        raise SmbError(f"connexion à {server} impossible : {exc}") from exc
    try:
        yield conn
    except SessionError as exc:
        raise SmbError(_describe(exc)) from exc
    finally:
        try:
            conn.logoff()
        except Exception:  # noqa: BLE001
            pass
        conn.close()


def _entry(path: UncPath, f) -> Entry:
    return Entry(
        path=path.canonical,
        name=f.get_longname(),
        is_dir=bool(f.is_directory()),
        size=int(f.get_filesize()),
        modified=_iso(f.get_mtime_epoch()),
    )


def stat(conn: SMBConnection, path: UncPath) -> Entry:
    if not path.parts:
        return Entry(path.canonical, path.share, True, 0, "")
    found = conn.listPath(path.share, path.smb_path)
    if not found:
        raise SmbError(f"introuvable : {path.canonical}")
    return _entry(path, found[0])


def list_dir(conn: SMBConnection, path: UncPath) -> list[tuple[UncPath, Entry]]:
    pattern = (path.smb_path.rstrip("\\") + "\\*") if path.parts else "\\*"
    result = []
    for f in conn.listPath(path.share, pattern):
        name = f.get_longname()
        if name in (".", ".."):
            continue
        child = UncPath(path.server, path.share, (*path.parts, name))
        result.append((child, _entry(child, f)))
    return result


def read_file(conn: SMBConnection, path: UncPath, max_bytes: int) -> bytes:
    info = stat(conn, path)
    if info.is_dir:
        raise SmbError(f"est un dossier : {path.canonical}")
    if info.size > max_bytes:
        raise TooLargeError(f"fichier trop volumineux ({info.size} octets, limite {max_bytes})")
    buf = io.BytesIO()

    def sink(data: bytes) -> None:
        if buf.tell() + len(data) > max_bytes:
            raise TooLargeError(f"fichier trop volumineux (limite {max_bytes} octets)")
        buf.write(data)

    conn.getFile(path.share, path.smb_path, sink)
    return buf.getvalue()


def write_file(conn: SMBConnection, path: UncPath, data: bytes) -> None:
    conn.putFile(path.share, path.smb_path, io.BytesIO(data).read)


def make_dir(conn: SMBConnection, path: UncPath) -> None:
    conn.createDirectory(path.share, path.smb_path)


def delete(conn: SMBConnection, path: UncPath) -> None:
    if stat(conn, path).is_dir:
        conn.deleteDirectory(path.share, path.smb_path)  # échoue si le dossier n'est pas vide
    else:
        conn.deleteFile(path.share, path.smb_path)


def rename(conn: SMBConnection, src: UncPath, dst: UncPath) -> None:
    if (src.server, src.share.lower()) != (dst.server, dst.share.lower()):
        raise SmbError("le renommage doit rester sur le même serveur et le même partage")
    conn.rename(src.share, src.smb_path, dst.smb_path)
