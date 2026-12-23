"""Chargement et validation de la configuration YAML."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Literal, get_origin, get_type_hints

import yaml

from .paths import PathPolicy

DEFAULT_CONFIG_PATH = "/etc/mcp/config.yaml"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8000
    path: str = "/mcp"
    public_url: str = "http://127.0.0.1:8000/mcp"


@dataclass(frozen=True)
class KerberosConfig:
    realm: str
    service_account: str
    keytab: str
    kdc: str | None = None
    tgt_refresh_seconds: int = 4 * 3600
    ticket_margin_seconds: int = 300


@dataclass(frozen=True)
class JwtConfig:
    issuer: str
    audience: str
    jwks_url: str
    algorithms: tuple[str, ...] = ("RS256",)
    leeway_seconds: int = 30
    user_claim: str = "upn"
    user_format: Literal["upn", "samaccountname"] = "upn"
    required_scopes: tuple[str, ...] = ()


@dataclass(frozen=True)
class SmbConfig:
    timeout_seconds: int = 30
    max_read_bytes: int = 100 * 1024 * 1024
    max_write_bytes: int = 100 * 1024 * 1024

    @property
    def max_request_body_bytes(self) -> int:
        """Taille maximale d'une requête HTTP MCP : un write_file en base64
        (4/3 du contenu) plus 1 Mio pour l'enveloppe JSON-RPC."""
        return -(-self.max_write_bytes * 4 // 3) + 1024 * 1024


@dataclass(frozen=True)
class Config:
    kerberos: KerberosConfig
    jwt: JwtConfig
    policy: PathPolicy
    server: ServerConfig = field(default_factory=ServerConfig)
    smb: SmbConfig = field(default_factory=SmbConfig)
    read_only: bool = False


def _section(raw: dict, name: str, required: bool = True) -> dict:
    value = raw.get(name)
    if value is None:
        if required:
            raise ConfigError(f"section '{name}' manquante (YAML ou variables MCP_SMB_{name.upper()}_*)")
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"section '{name}' : un objet est attendu")
    return value


def _build(cls, data: dict, name: str):
    try:
        return cls(**data)
    except TypeError as exc:
        raise ConfigError(
            f"section '{name}' invalide : {exc} (YAML ou variables MCP_SMB_{name.upper()}_*)") from exc


def parse_config(raw: dict) -> Config:
    if not isinstance(raw, dict):
        raise ConfigError("la configuration doit être un objet YAML")

    krb = _build(KerberosConfig, _section(raw, "kerberos"), "kerberos")
    if not os.path.isfile(krb.keytab):
        raise ConfigError(f"keytab introuvable : {krb.keytab}")

    jwt_raw = dict(_section(raw, "jwt"))
    for key in ("algorithms", "required_scopes"):
        if key in jwt_raw:
            jwt_raw[key] = tuple(jwt_raw[key] or ())
    jwt_cfg = _build(JwtConfig, jwt_raw, "jwt")
    if jwt_cfg.user_format not in ("upn", "samaccountname"):
        raise ConfigError("jwt.user_format doit valoir 'upn' ou 'samaccountname'")
    if any(alg.lower() == "none" or alg.startswith("HS") for alg in jwt_cfg.algorithms):
        raise ConfigError("jwt.algorithms : seuls les algorithmes asymétriques sont acceptés")

    patterns = raw.get("allowed_paths") or []
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise ConfigError("allowed_paths doit être une liste de chaînes")
    try:
        policy = PathPolicy(patterns)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if not patterns:
        raise ConfigError("allowed_paths est vide : aucun chemin ne serait accessible")

    return Config(
        kerberos=krb,
        jwt=jwt_cfg,
        policy=policy,
        server=_build(ServerConfig, _section(raw, "server", required=False), "server"),
        smb=_build(SmbConfig, _section(raw, "smb", required=False), "smb"),
        read_only=bool(raw.get("read_only", False)),
    )


ENV_PREFIX = "MCP_SMB_"
_SECTIONS = {"server": ServerConfig, "kerberos": KerberosConfig, "jwt": JwtConfig, "smb": SmbConfig}
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _env_name(*parts: str) -> str:
    return ENV_PREFIX + "_".join(p.upper() for p in parts)


def _convert(value: str, hint: Any, name: str) -> Any:
    if hint is bool:
        low = value.strip().lower()
        if low in _TRUE:
            return True
        if low in _FALSE:
            return False
        raise ConfigError(f"{name} : booléen attendu (true/false)")
    if hint is int:
        try:
            return int(value)
        except ValueError as exc:
            raise ConfigError(f"{name} : entier attendu") from exc
    if get_origin(hint) is tuple:
        return [v.strip() for v in value.split(",") if v.strip()]
    return value  # str, str | None, Literal[...]


def _parse_patterns(value: str) -> list[str]:
    """Regex de la liste blanche : tableau JSON, ou une regex par ligne."""
    value = value.strip()
    if value.startswith("["):
        try:
            patterns = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{ENV_PREFIX}ALLOWED_PATHS : JSON invalide ({exc})") from exc
        if not isinstance(patterns, list):
            raise ConfigError(f"{ENV_PREFIX}ALLOWED_PATHS : tableau JSON attendu")
        return patterns
    return [line.strip() for line in value.splitlines() if line.strip()]


def apply_env(raw: dict, environ: Mapping[str, str]) -> dict:
    """Superpose les variables MCP_SMB_<SECTION>_<CLE> à la configuration YAML."""
    raw = {k: (dict(v) if isinstance(v, dict) else v) for k, v in raw.items()}
    for section, cls in _SECTIONS.items():
        hints = get_type_hints(cls)
        for f in fields(cls):
            name = _env_name(section, f.name)
            if name in environ:
                raw.setdefault(section, {})
                if not isinstance(raw[section], dict):
                    raise ConfigError(f"section '{section}' : un objet est attendu")
                raw[section][f.name] = _convert(environ[name], hints[f.name], name)
    if _env_name("allowed_paths") in environ:
        raw["allowed_paths"] = _parse_patterns(environ[_env_name("allowed_paths")])
    if _env_name("read_only") in environ:
        raw["read_only"] = _convert(environ[_env_name("read_only")], bool, _env_name("read_only"))
    return raw


def load_config(path: str | None = None, environ: Mapping[str, str] | None = None) -> Config:
    """YAML (facultatif) puis variables d'environnement, qui ont priorité."""
    environ = os.environ if environ is None else environ
    explicit = path or environ.get(f"{ENV_PREFIX}CONFIG")
    path = explicit or DEFAULT_CONFIG_PATH
    raw: Any = {}
    if explicit or Path(path).exists():
        try:
            raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except OSError as exc:
            raise ConfigError(f"lecture de {path} impossible : {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("la configuration doit être un objet YAML")
    return parse_config(apply_env(raw, environ))
