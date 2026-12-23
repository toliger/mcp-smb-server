"""Chargement et validation de la configuration YAML."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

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
    max_read_bytes: int = 10 * 1024 * 1024
    max_write_bytes: int = 10 * 1024 * 1024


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
            raise ConfigError(f"section '{name}' manquante")
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"section '{name}' : un objet est attendu")
    return value


def _build(cls, data: dict, name: str):
    try:
        return cls(**data)
    except TypeError as exc:
        raise ConfigError(f"section '{name}' invalide : {exc}") from exc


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


def load_config(path: str | None = None) -> Config:
    path = path or os.environ.get("MCP_SMB_CONFIG", DEFAULT_CONFIG_PATH)
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"lecture de {path} impossible : {exc}") from exc
    return parse_config(raw)
