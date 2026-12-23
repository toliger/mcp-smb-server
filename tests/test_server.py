"""Serveur MCP complet via HTTP : JWT, liste blanche, outils (Kerberos et SMB simulés)."""

import json
import time
from contextlib import contextmanager

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from mcp_smb import server as server_mod
from mcp_smb import smb
from mcp_smb.auth import JwtValidator
from mcp_smb.config import parse_config

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJwks:
    def get_signing_key_from_jwt(self, token):
        class K:
            key = KEY.public_key()
        return K()


class FakeConn:
    files = {"\\doc.txt": b"bonjour", "\\secret.txt": b"x"}


class FakeBroker:
    def __init__(self, cfg):
        self.calls = []

    def ticket_for(self, user, server):
        self.calls.append((user.name, server))
        return object()


@contextmanager
def fake_connect(server, ticket, cfg):
    yield FakeConn()


def fake_list_dir(conn, path):
    out = []
    for name in ("doc.txt", "secret.txt"):
        child = path.child(name)
        out.append((child, smb.Entry(child.canonical, name, False, 7, "2026-01-01T00:00:00+00:00")))
    return out


@pytest.fixture
def client(monkeypatch, tmp_path):
    keytab = tmp_path / "svc.keytab"
    keytab.write_bytes(b"")
    cfg = parse_config({
        "kerberos": {"realm": "CORP.LOCAL", "service_account": "svc-mcp", "keytab": str(keytab)},
        "jwt": {"issuer": "https://idp/", "audience": "mcp-smb", "jwks_url": "https://idp/jwks"},
        "server": {"public_url": "http://testserver/mcp"},
        "allowed_paths": [r"//fs01\.corp\.local/partage/doc\.txt", r"//fs01\.corp\.local/partage"],
    })
    monkeypatch.setattr(server_mod, "KerberosBroker", FakeBroker)
    monkeypatch.setattr(JwtValidator, "__init__",
                        lambda self, c: (setattr(self, "_cfg", c), setattr(self, "_jwks", FakeJwks()))[0])
    monkeypatch.setattr(smb, "connect", fake_connect)
    monkeypatch.setattr(smb, "list_dir", fake_list_dir)
    monkeypatch.setattr(smb, "read_file", lambda conn, p, m: FakeConn.files[p.smb_path])

    monkeypatch.setattr(smb, "stat", lambda conn, p: (_ for _ in ()).throw(smb.SmbError("absent")))
    monkeypatch.setattr(smb, "write_file", lambda conn, p, data: WRITTEN.update({p.canonical: len(data)}))

    app = server_mod.build_server(cfg).streamable_http_app(
        streamable_http_path="/mcp", stateless_http=True, json_response=True, host="testserver",
        max_request_body_size=cfg.smb.max_request_body_bytes)
    with TestClient(app, base_url="http://testserver") as c:
        yield c


WRITTEN = {}


def bearer(upn="alice.martin@corp.com"):
    tok = jwt.encode({"iss": "https://idp/", "aud": "mcp-smb", "exp": int(time.time()) + 300,
                      "sub": "1", "upn": upn}, KEY, algorithm="RS256")
    return {"Authorization": f"Bearer {tok}"}


def rpc(client, method, params=None, headers=None):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
         "MCP-Protocol-Version": "2025-06-18", **(headers or {})}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return client.post("/mcp", headers=h, content=json.dumps(body))


def call(client, tool, args, headers=None):
    r = rpc(client, "tools/call", {"name": tool, "arguments": args}, headers or bearer())
    assert r.status_code == 200, r.text
    return r.json()["result"]


def test_requires_jwt(client):
    assert rpc(client, "tools/list").status_code == 401
    assert rpc(client, "tools/list", headers={"Authorization": "Bearer abc"}).status_code == 401


def test_list_tools(client):
    r = rpc(client, "tools/list", headers=bearer())
    assert r.status_code == 200, r.text
    names = {t["name"] for t in r.json()["result"]["tools"]}
    assert {"list_directory", "read_file", "write_file", "move", "delete", "stat"} <= names


def test_read_allowed(client):
    result = call(client, "read_file", {"path": r"\\fs01.corp.local\partage\doc.txt"})
    assert not result.get("isError"), result
    assert result["content"][0]["text"] == "bonjour"


def test_read_denied_by_allowlist(client):
    result = call(client, "read_file", {"path": "//fs01.corp.local/partage/secret.txt"})
    assert result["isError"]
    assert "liste blanche" in result["content"][0]["text"]


def test_traversal_denied(client):
    result = call(client, "read_file", {"path": "//fs01.corp.local/partage/x/../secret.txt"})
    assert result["isError"]


def test_listing_filtered(client):
    result = call(client, "list_directory", {"path": "//fs01.corp.local/partage"})
    assert not result.get("isError"), result
    text = json.dumps(result)
    assert "doc.txt" in text and "secret.txt" not in text


def test_large_write_accepted(client):
    import base64
    data = base64.b64encode(b"x" * (6 * 1024 * 1024)).decode()  # > 4 Mio, ancienne limite du SDK
    result = call(client, "write_file", {"path": "//fs01.corp.local/partage/doc.txt",
                                         "content": data, "encoding": "base64"})
    assert not result.get("isError"), result
    assert WRITTEN["//fs01.corp.local/partage/doc.txt"] == 6 * 1024 * 1024
