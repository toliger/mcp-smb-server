"""Serveur MCP : outils filesystem sur des partages SMB, au nom de l'utilisateur du JWT."""

from __future__ import annotations

import base64
import logging
from typing import Any, Callable, Literal, TypeVar

from importlib.metadata import PackageNotFoundError, version as package_version

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from . import smb
from .auth import AuthError, Identity, JwtTokenVerifier, JwtValidator
from .config import Config, ConfigError, load_config
from .kerberos import DelegationError, KerberosBroker
from .paths import PathError, UncPath

log = logging.getLogger("mcp_smb")
audit = logging.getLogger("mcp_smb.audit")

T = TypeVar("T")

try:
    __version__ = package_version("mcp-smb")
except PackageNotFoundError:  # exécution depuis les sources sans installation
    __version__ = "0.0.0"


class App:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.validator = JwtValidator(cfg.jwt)
        self.broker = KerberosBroker(cfg.kerberos)

    # -- identité -----------------------------------------------------------------

    async def identity(self, ctx: Context) -> Identity:
        """Utilisateur de la requête en cours, à partir du JWT déjà vérifié par le transport."""
        token = get_access_token()
        if token is not None and token.claims:
            claims = token.claims
        else:
            # Repli : relire l'en-tête Authorization de la requête HTTP de cet appel.
            header = (ctx.headers or {}).get("authorization", "")
            scheme, _, raw = header.partition(" ")
            if scheme.lower() != "bearer" or not raw:
                raise ToolError("authentification requise")
            try:
                claims = await anyio.to_thread.run_sync(self.validator.decode, raw.strip())
            except AuthError as exc:
                raise ToolError(str(exc)) from exc
        try:
            return self.validator.identity(claims)
        except AuthError as exc:
            raise ToolError(str(exc)) from exc

    # -- exécution ----------------------------------------------------------------

    def check(self, raw: str) -> UncPath:
        try:
            return self.cfg.policy.check(raw)
        except PathError as exc:
            raise ToolError(str(exc)) from exc

    def require_write(self) -> None:
        if self.cfg.read_only:
            raise ToolError("le serveur est configuré en lecture seule")

    async def run(self, ctx: Context, op: str, paths: list[UncPath],
                  action: Callable[[Any], T]) -> T:
        """Obtient le ticket délégué, ouvre la session SMB et exécute action(conn)."""
        user = await self.identity(ctx)
        server = paths[0].server
        targets = " -> ".join(p.canonical for p in paths)

        def work() -> T:
            ticket = self.broker.ticket_for(user, server)
            with smb.connect(server, ticket, self.cfg.smb) as conn:
                return action(conn)

        try:
            result = await anyio.to_thread.run_sync(work)
        except (DelegationError, smb.SmbError) as exc:
            audit.warning("user=%s op=%s path=%s result=error detail=%s", user.name, op, targets, exc)
            raise ToolError(str(exc)) from exc
        audit.info("user=%s op=%s path=%s result=ok", user.name, op, targets)
        return result


def build_server(cfg: Config) -> MCPServer:
    app = App(cfg)
    mcp = MCPServer(
        name="mcp-smb",
        version=__version__,
        instructions=(
            "Accès aux partages de fichiers SMB de l'entreprise, avec les droits de l'utilisateur connecté. "
            "Les chemins sont au format UNC //serveur.fqdn/partage/dossier/fichier. "
            "Seuls les chemins de la liste blanche sont accessibles : appeler allowed_paths pour la connaître."
        ),
        token_verifier=JwtTokenVerifier(app.validator),
        auth=AuthSettings(
            issuer_url=cfg.jwt.issuer,
            resource_server_url=cfg.server.public_url,
            required_scopes=list(cfg.jwt.required_scopes) or None,
            validate_token_resource=False,  # l'audience est vérifiée par JwtValidator
        ),
    )

    @mcp.tool()
    def allowed_paths() -> list[str]:
        """Liste les regex de chemins autorisés (forme //serveur/partage/..., insensible à la casse)."""
        return list(cfg.policy.patterns)

    @mcp.tool()
    async def list_directory(path: str, ctx: Context) -> list[dict]:
        """Liste le contenu d'un dossier. Les entrées hors liste blanche sont masquées."""
        target = app.check(path)

        def action(conn):
            entries = smb.list_dir(conn, target)
            return [e.__dict__ for child, e in entries if cfg.policy.is_allowed(child)]

        return await app.run(ctx, "list", [target], action)

    @mcp.tool()
    async def stat(path: str, ctx: Context) -> dict:
        """Renvoie le type, la taille et la date de modification d'un fichier ou dossier."""
        target = app.check(path)
        return await app.run(ctx, "stat", [target], lambda conn: smb.stat(conn, target).__dict__)

    @mcp.tool()
    async def read_file(path: str, ctx: Context,
                        encoding: Literal["text", "base64"] = "text") -> str:
        """Lit un fichier. encoding='text' décode en UTF-8, 'base64' renvoie le contenu brut encodé."""
        target = app.check(path)
        data = await app.run(ctx, "read", [target],
                             lambda conn: smb.read_file(conn, target, cfg.smb.max_read_bytes))
        if encoding == "base64":
            return base64.b64encode(data).decode("ascii")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ToolError("fichier non UTF-8 : relire avec encoding='base64'") from exc

    @mcp.tool()
    async def write_file(path: str, content: str, ctx: Context,
                         encoding: Literal["text", "base64"] = "text",
                         overwrite: bool = False) -> str:
        """Écrit un fichier. Refuse d'écraser un fichier existant sauf si overwrite=true."""
        app.require_write()
        target = app.check(path)
        if not target.parts:
            raise ToolError("chemin de fichier attendu, pas un partage")
        try:
            data = base64.b64decode(content, validate=True) if encoding == "base64" else content.encode("utf-8")
        except ValueError as exc:
            raise ToolError("contenu base64 invalide") from exc
        if len(data) > cfg.smb.max_write_bytes:
            raise ToolError(f"contenu trop volumineux (limite {cfg.smb.max_write_bytes} octets)")

        def action(conn):
            if not overwrite:
                try:
                    smb.stat(conn, target)
                except smb.SmbError:
                    pass
                else:
                    raise smb.SmbError(f"le fichier existe déjà : {target.canonical}")
            smb.write_file(conn, target, data)
            return f"{len(data)} octets écrits dans {target.canonical}"

        return await app.run(ctx, "write", [target], action)

    @mcp.tool()
    async def create_directory(path: str, ctx: Context) -> str:
        """Crée un dossier (le dossier parent doit exister)."""
        app.require_write()
        target = app.check(path)
        if not target.parts:
            raise ToolError("chemin de dossier attendu, pas un partage")

        def action(conn):
            smb.make_dir(conn, target)
            return f"dossier créé : {target.canonical}"

        return await app.run(ctx, "mkdir", [target], action)

    @mcp.tool()
    async def delete(path: str, ctx: Context) -> str:
        """Supprime un fichier ou un dossier vide."""
        app.require_write()
        target = app.check(path)
        if not target.parts:
            raise ToolError("impossible de supprimer un partage")

        def action(conn):
            smb.delete(conn, target)
            return f"supprimé : {target.canonical}"

        return await app.run(ctx, "delete", [target], action)

    @mcp.tool()
    async def move(source: str, destination: str, ctx: Context) -> str:
        """Renomme ou déplace un fichier ou dossier, sur le même serveur et le même partage."""
        app.require_write()
        src = app.check(source)
        dst = app.check(destination)
        if not src.parts or not dst.parts:
            raise ToolError("impossible de déplacer un partage")

        def action(conn):
            smb.rename(conn, src, dst)
            return f"déplacé : {src.canonical} -> {dst.canonical}"

        return await app.run(ctx, "move", [src, dst], action)

    return mcp


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    log.info("mcp-smb %s", __version__)
    try:
        cfg = load_config()
        mcp = build_server(cfg)
    except (ConfigError, DelegationError) as exc:
        log.critical("démarrage impossible : %s", exc)
        raise SystemExit(1) from exc
    mcp.run(
        "streamable-http",
        host=cfg.server.host,
        port=cfg.server.port,
        streamable_http_path=cfg.server.path,
        stateless_http=True,   # pas de session partagée : chaque appel porte son JWT
        json_response=True,
        # Le SDK refuse par défaut les requêtes de plus de 4 Mio : on l'aligne
        # sur MCP_SMB_SMB_MAX_WRITE_BYTES.
        max_request_body_size=cfg.smb.max_request_body_bytes,
    )


if __name__ == "__main__":
    main()
