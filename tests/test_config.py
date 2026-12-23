import pytest

from mcp_smb.config import ConfigError, load_config

BASE_ENV = {
    "MCP_SMB_KERBEROS_REALM": "CORP.LOCAL",
    "MCP_SMB_KERBEROS_SERVICE_ACCOUNT": "svc-mcp",
    "MCP_SMB_JWT_ISSUER": "https://idp/",
    "MCP_SMB_JWT_AUDIENCE": "mcp-smb",
    "MCP_SMB_JWT_JWKS_URL": "https://idp/jwks",
}


@pytest.fixture
def keytab(tmp_path):
    k = tmp_path / "svc.keytab"
    k.write_bytes(b"")
    return str(k)


def env(keytab, **extra):
    e = {**BASE_ENV, "MCP_SMB_KERBEROS_KEYTAB": keytab,
         "MCP_SMB_ALLOWED_PATHS": r"//fs01\.corp\.local/partage(/.*)?", "MCP_SMB_CONFIG": ""}
    e.update(extra)
    return e


def test_env_only(keytab, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    cfg = load_config(environ={
        **env(keytab),
        "MCP_SMB_SERVER_PORT": "9000",
        "MCP_SMB_KERBEROS_KDC": "dc01.corp.local",
        "MCP_SMB_JWT_ALGORITHMS": "RS256, ES256",
        "MCP_SMB_READ_ONLY": "true",
    })
    assert cfg.server.port == 9000
    assert cfg.kerberos.kdc == "dc01.corp.local"
    assert cfg.jwt.algorithms == ("RS256", "ES256")
    assert cfg.read_only is True
    assert cfg.policy.patterns == (r"//fs01\.corp\.local/partage(/.*)?",)


def test_allowed_paths_formats(keytab):
    lines = load_config(environ=env(keytab, MCP_SMB_ALLOWED_PATHS="//a\\.b/c(/.*)?\n\n//d\\.e/f"))
    assert lines.policy.patterns == ("//a\\.b/c(/.*)?", "//d\\.e/f")
    js = load_config(environ=env(keytab, MCP_SMB_ALLOWED_PATHS='["//a\\\\.b/c", "//x\\\\.y/z"]'))
    assert js.policy.patterns == ("//a\\.b/c", "//x\\.y/z")


def test_env_overrides_yaml(keytab, tmp_path):
    yml = tmp_path / "config.yaml"
    yml.write_text(f"""
kerberos: {{realm: CORP.LOCAL, service_account: svc-yaml, keytab: {keytab}}}
jwt: {{issuer: https://idp/, audience: from-yaml, jwks_url: https://idp/jwks}}
allowed_paths: ['//fs01\\.corp\\.local/x']
""")
    cfg = load_config(environ={"MCP_SMB_CONFIG": str(yml), "MCP_SMB_JWT_AUDIENCE": "from-env"})
    assert cfg.jwt.audience == "from-env"
    assert cfg.kerberos.service_account == "svc-yaml"


def test_explicit_missing_file(keytab):
    with pytest.raises(ConfigError, match="lecture"):
        load_config(environ=env(keytab, MCP_SMB_CONFIG="/nonexistent/config.yaml"))


@pytest.mark.parametrize("name, value", [
    ("MCP_SMB_SERVER_PORT", "abc"),
    ("MCP_SMB_READ_ONLY", "peut-etre"),
    ("MCP_SMB_ALLOWED_PATHS", "[pas du json"),
    ("MCP_SMB_ALLOWED_PATHS", "//fs01(.corp"),
])
def test_invalid_values(keytab, name, value):
    with pytest.raises(ConfigError):
        load_config(environ=env(keytab, **{name: value}))


def test_missing_required(keytab):
    e = env(keytab)
    del e["MCP_SMB_JWT_AUDIENCE"]
    with pytest.raises(ConfigError, match="MCP_SMB_JWT_"):
        load_config(environ=e)


def test_size_limits(keytab):
    cfg = load_config(environ=env(keytab))
    assert cfg.smb.max_read_bytes == cfg.smb.max_write_bytes == 100 * 1024 * 1024
    # un write_file de 100 Mio en base64 doit tenir dans la requête HTTP
    assert cfg.smb.max_request_body_bytes >= 100 * 1024 * 1024 * 4 / 3 + 64 * 1024
    small = load_config(environ=env(keytab, MCP_SMB_SMB_MAX_WRITE_BYTES="3"))
    assert small.smb.max_request_body_bytes == 4 + 1024 * 1024
