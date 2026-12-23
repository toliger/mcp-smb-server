import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from mcp_smb.auth import AuthError, JwtValidator
from mcp_smb.config import JwtConfig

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJwks:
    def get_signing_key_from_jwt(self, token):
        class K:
            key = KEY.public_key()
        return K()


def make_validator(**overrides):
    cfg = JwtConfig(issuer="https://idp/", audience="mcp-smb", jwks_url="https://idp/jwks", **overrides)
    v = JwtValidator(cfg)
    v._jwks = FakeJwks()
    return v


def token(key=KEY, alg="RS256", **claims):
    base = {"iss": "https://idp/", "aud": "mcp-smb", "exp": int(time.time()) + 300,
            "sub": "123", "upn": "alice.martin@corp.com"}
    base.update(claims)
    return jwt.encode({k: v for k, v in base.items() if v is not None}, key, algorithm=alg)


def test_valid_upn():
    v = make_validator()
    ident = v.identity(v.decode(token()))
    assert ident.name == "alice.martin@corp.com" and ident.enterprise


def test_samaccountname():
    v = make_validator(user_claim="sam", user_format="samaccountname")
    ident = v.identity(v.decode(token(sam="amartin")))
    assert ident.name == "amartin" and not ident.enterprise


@pytest.mark.parametrize("claims", [
    {"aud": "autre"},
    {"iss": "https://evil/"},
    {"exp": int(time.time()) - 3600},
    {"exp": None},
])
def test_rejected_claims(claims):
    v = make_validator()
    with pytest.raises(AuthError):
        v.decode(token(**claims))


def test_bad_signature():
    v = make_validator()
    with pytest.raises(AuthError):
        v.decode(token(key=OTHER_KEY))


def test_hs256_rejected():
    v = make_validator()
    forged = jwt.encode({"iss": "https://idp/", "aud": "mcp-smb", "exp": int(time.time()) + 300},
                        "secret", algorithm="HS256")
    with pytest.raises(AuthError):
        v.decode(forged)


@pytest.mark.parametrize("upn", [None, "", "alice", "a b@corp.com", "alice@corp.com\x00"])
def test_bad_identity(upn):
    v = make_validator()
    with pytest.raises(AuthError):
        v.identity({"upn": upn})
