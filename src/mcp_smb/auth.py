"""Validation du JWT transmis par la gateway et extraction de l'utilisateur AD."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

import anyio
import jwt
from jwt import PyJWKClient

from mcp.server.auth.provider import AccessToken

from .config import JwtConfig

log = logging.getLogger(__name__)

# UPN : partie locale + domaine ; sAMAccountName : 1 à 20 caractères sans caractères réservés.
_UPN = re.compile(r"^[A-Za-z0-9._'-]{1,64}@[A-Za-z0-9.-]{1,253}$")
_SAM = re.compile(r'^[^"/\\\[\]:;|=,+*?<>@\s]{1,20}$')


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    """Utilisateur au nom duquel le MCP agit."""

    name: str              # UPN ou sAMAccountName, tel qu'issu du JWT
    enterprise: bool       # True : nom NT-ENTERPRISE (UPN) pour S4U2Self
    subject: str | None
    issuer: str | None


class JwtValidator:
    def __init__(self, cfg: JwtConfig):
        self._cfg = cfg
        self._jwks = PyJWKClient(cfg.jwks_url, cache_keys=True, lifespan=3600)

    def decode(self, token: str) -> dict[str, Any]:
        """Vérifie signature, iss, aud, exp, nbf. Appel bloquant (JWKS)."""
        try:
            key = self._jwks.get_signing_key_from_jwt(token)
            return jwt.decode(
                token,
                key.key,
                algorithms=list(self._cfg.algorithms),
                audience=self._cfg.audience,
                issuer=self._cfg.issuer,
                leeway=self._cfg.leeway_seconds,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"JWT refusé : {exc}") from exc

    def identity(self, claims: dict[str, Any]) -> Identity:
        value = claims.get(self._cfg.user_claim)
        if not isinstance(value, str) or not value:
            raise AuthError(f"claim '{self._cfg.user_claim}' absent du JWT")
        if self._cfg.user_format == "upn":
            if not _UPN.match(value):
                raise AuthError("UPN invalide dans le JWT")
            return Identity(value, True, claims.get("sub"), claims.get("iss"))
        if not _SAM.match(value):
            raise AuthError("sAMAccountName invalide dans le JWT")
        return Identity(value, False, claims.get("sub"), claims.get("iss"))

    @staticmethod
    def scopes(claims: dict[str, Any]) -> list[str]:
        scope = claims.get("scope") or claims.get("scp") or []
        if isinstance(scope, str):
            return scope.split()
        return [s for s in scope if isinstance(s, str)]


class JwtTokenVerifier:
    """TokenVerifier du SDK MCP : rejette en HTTP 401 tout appel sans JWT valide."""

    def __init__(self, validator: JwtValidator):
        self._validator = validator

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = await anyio.to_thread.run_sync(self._validator.decode, token)
            self._validator.identity(claims)
        except AuthError as exc:
            log.warning("authentification refusée : %s", exc)
            return None
        aud = claims.get("aud")
        return AccessToken(
            token=token,
            client_id=str(claims.get("azp") or claims.get("client_id") or claims.get("sub") or "unknown"),
            scopes=self._validator.scopes(claims),
            expires_at=claims.get("exp"),
            resource=aud if isinstance(aud, str) else None,
            subject=claims.get("sub"),
            claims=claims,
        )
