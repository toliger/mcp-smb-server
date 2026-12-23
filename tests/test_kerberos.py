"""Chaîne S4U2Self + S4U2Proxy contre un faux KDC en mémoire.

Le faux KDC décode les TGS-REQ réellement produits, vérifie le checksum
PA-FOR-USER et le ticket additionnel, puis répond avec des TGS-REP chiffrés
comme le ferait un DC. On valide ainsi l'encodage ASN.1 et le déchiffrement
de la réponse, sans AD.
"""

import datetime as dt
import os
import struct

import pytest
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AP_REQ, AS_REP, TGS_REP, TGS_REQ, Authenticator, EncTGSRepPart, PA_FOR_USER_ENC, seq_set,
)
from impacket.krb5.crypto import Key, _enctype_table, _HMACMD5
from impacket.krb5.kerberosv5 import KerberosError
from impacket.krb5.types import KerberosTime, Principal

from mcp_smb import kerberos
from mcp_smb.auth import Identity
from mcp_smb.config import KerberosConfig

AES256 = constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value
REALM = "CORP.LOCAL"
CIPHER = _enctype_table[AES256]
TGT_SESSION = Key(AES256, os.urandom(32))
SERVICE_SESSION = Key(AES256, os.urandom(32))
END = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)


def _ticket(rep, sname: str, stype: int):
    seq_set(rep, "ticket", lambda t: _fill_ticket(t, sname, stype))


def _fill_ticket(t, sname, stype):
    t["tkt-vno"] = 5
    t["realm"] = REALM
    seq_set(t, "sname", Principal(sname, type=stype).components_to_asn1)
    t["enc-part"] = noValue
    t["enc-part"]["etype"] = AES256
    t["enc-part"]["cipher"] = b"opaque-" + sname.encode()
    return t


def _set_cname(rep, name):
    rep["crealm"] = REALM
    seq_set(rep, "cname", Principal(name, type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)


def make_tgt() -> bytes:
    rep = AS_REP()
    rep["pvno"] = 5
    rep["msg-type"] = int(constants.ApplicationTagNumbers.AS_REP.value)
    _set_cname(rep, "svc-mcp")
    _ticket(rep, f"krbtgt/{REALM}", constants.PrincipalNameType.NT_SRV_INST.value)
    rep["enc-part"] = noValue
    rep["enc-part"]["etype"] = AES256
    rep["enc-part"]["cipher"] = b"unused"
    return encoder.encode(rep)


def tgs_rep(cname: str, sname: str, enc_key: Key | None) -> bytes:
    rep = TGS_REP()
    rep["pvno"] = 5
    rep["msg-type"] = int(constants.ApplicationTagNumbers.TGS_REP.value)
    _set_cname(rep, cname)
    _ticket(rep, sname, constants.PrincipalNameType.NT_SRV_INST.value)

    part = EncTGSRepPart()
    part["key"] = noValue
    part["key"]["keytype"] = AES256
    part["key"]["keyvalue"] = (enc_key or SERVICE_SESSION).contents
    part["last-req"] = noValue
    part["last-req"][0] = noValue
    part["last-req"][0]["lr-type"] = 0
    part["last-req"][0]["lr-value"] = KerberosTime.to_asn1(END)
    part["nonce"] = 1
    part["flags"] = constants.encodeFlags([])
    part["authtime"] = KerberosTime.to_asn1(END - dt.timedelta(hours=10))
    part["endtime"] = KerberosTime.to_asn1(END)
    part["srealm"] = REALM
    seq_set(part, "sname", Principal(sname, type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)

    rep["enc-part"] = noValue
    rep["enc-part"]["etype"] = AES256
    rep["enc-part"]["cipher"] = CIPHER.encrypt(TGT_SESSION, 8, encoder.encode(part), None)
    return encoder.encode(rep)


class FakeKdc:
    def __init__(self):
        self.requests = []

    def __call__(self, data, realm, kdc):
        req = decoder.decode(data, asn1Spec=TGS_REQ())[0]
        # Authenticator du PA-TGS-REQ déchiffrable avec la clé de session du TGT.
        ap_req = decoder.decode(req["padata"][0]["padata-value"], asn1Spec=AP_REQ())[0]
        auth = decoder.decode(CIPHER.decrypt(TGT_SESSION, 7, ap_req["authenticator"]["cipher"]),
                              asn1Spec=Authenticator())[0]
        assert str(auth["cname"]["name-string"][0]) == "svc-mcp"

        pa_type = int(req["padata"][1]["padata-type"])
        sname = "/".join(str(c) for c in req["req-body"]["sname"]["name-string"])
        if pa_type == constants.PreAuthenticationDataTypes.PA_FOR_USER.value:
            pa = decoder.decode(req["padata"][1]["padata-value"], asn1Spec=PA_FOR_USER_ENC())[0]
            name_type = int(pa["userName"]["name-type"])
            user = str(pa["userName"]["name-string"][0])
            expected = _HMACMD5.checksum(
                TGT_SESSION, 17, struct.pack("<I", name_type) + user.encode() + REALM.encode() + b"Kerberos")
            assert bytes(pa["cksum"]["checksum"]) == expected
            assert sname == "svc-mcp"
            self.requests.append(("s4u2self", name_type, user))
            return tgs_rep("amartin", "svc-mcp", Key(AES256, os.urandom(32)))

        assert pa_type == constants.PreAuthenticationDataTypes.PA_PAC_OPTIONS.value
        additional = req["req-body"]["additional-tickets"][0]
        assert str(additional["sname"]["name-string"][0]) == "svc-mcp"
        self.requests.append(("s4u2proxy", sname))
        return tgs_rep("amartin", sname, None)


@pytest.fixture
def broker(monkeypatch, tmp_path):
    monkeypatch.setattr(kerberos.KerberosBroker, "_load_key", lambda self, cfg: os.urandom(32))
    monkeypatch.setattr(kerberos, "getKerberosTGT",
                        lambda *a, **k: (make_tgt(), CIPHER, TGT_SESSION, TGT_SESSION))
    kdc = FakeKdc()
    monkeypatch.setattr(kerberos, "sendReceive", kdc)
    cfg = KerberosConfig(realm="corp.local", service_account="svc-mcp", keytab=str(tmp_path / "k"))
    b = kerberos.KerberosBroker(cfg)
    b.kdc = kdc
    return b


def test_s4u_enterprise_name(broker):
    user = Identity("alice.martin@corp.com", True, None, None)
    ticket = broker.ticket_for(user, "fs01.corp.local")

    assert broker.kdc.requests == [
        ("s4u2self", constants.PrincipalNameType.NT_ENTERPRISE.value, "alice.martin@corp.com"),
        ("s4u2proxy", "cifs/fs01.corp.local"),
    ]
    assert ticket.client_name == "amartin"
    assert ticket.client_realm == REALM
    assert ticket.session_key.contents == SERVICE_SESSION.contents
    assert ticket.end_time == END.timestamp()
    tgs = ticket.as_tgs()
    assert decoder.decode(tgs["KDC_REP"], asn1Spec=TGS_REP())[0]["ticket"]["sname"]["name-string"][1] \
        == "fs01.corp.local"


def test_s4u_samaccountname_and_cache(broker):
    user = Identity("amartin", False, None, None)
    first = broker.ticket_for(user, "fs01.corp.local")
    second = broker.ticket_for(user, "FS01.corp.local")
    assert first is second
    assert broker.kdc.requests[0] == ("s4u2self", constants.PrincipalNameType.NT_PRINCIPAL.value, "amartin")
    assert len(broker.kdc.requests) == 2


def test_kdc_error_becomes_delegation_error(broker, monkeypatch):
    def refuse(*a, **k):
        raise KerberosError(error=constants.ErrorCodes.KDC_ERR_BADOPTION.value)
    monkeypatch.setattr(kerberos, "sendReceive", refuse)
    with pytest.raises(kerberos.DelegationError, match="cifs/fs01.corp.local"):
        broker.ticket_for(Identity("bob", False, None, None), "fs01.corp.local")


def test_corrupt_keytab(tmp_path):
    bad = tmp_path / "bad.keytab"
    bad.write_bytes(b"")
    cfg = KerberosConfig(realm="corp.local", service_account="svc-mcp", keytab=str(bad))
    with pytest.raises(kerberos.DelegationError, match="corrompu"):
        kerberos.KerberosBroker(cfg)


def _keytab_bytes(entries):
    """Keytab au format MIT 0x0502 : [(principal, realm, kvno, enctype, clé)]."""
    def counted(b):
        return struct.pack("!H", len(b)) + b
    out = struct.pack("!H", 0x0502)
    for name, realm, kvno, enctype, key in entries:
        e = (struct.pack("!H", 1) + counted(realm.encode()) + counted(name.encode())
             + struct.pack("!I", 1) + struct.pack("!I", 0) + struct.pack("!B", kvno)
             + struct.pack("!H", enctype) + counted(key))
        out += struct.pack("!i", len(e)) + e
    return out


def test_load_key_from_real_keytab(tmp_path):
    aes128 = bytes(range(16))
    aes256 = bytes(range(100, 132))
    kt = tmp_path / "svc.keytab"
    kt.write_bytes(_keytab_bytes([
        ("autre", "CORP.LOCAL", 2, 18, os.urandom(32)),
        ("svc-mcp", "CORP.LOCAL", 2, 17, aes128),
        ("svc-mcp", "CORP.LOCAL", 2, 18, aes256),
    ]))
    cfg = KerberosConfig(realm="corp.local", service_account="svc-mcp", keytab=str(kt))
    assert kerberos.KerberosBroker(cfg)._aes_key == aes256   # AES256 préférée

    kt.write_bytes(_keytab_bytes([("svc-mcp", "CORP.LOCAL", 2, 17, aes128)]))
    assert kerberos.KerberosBroker(cfg)._aes_key == aes128   # repli sur AES128


def test_keytab_without_aes(tmp_path):
    kt = tmp_path / "svc.keytab"
    kt.write_bytes(_keytab_bytes([("svc-mcp", "CORP.LOCAL", 2, 23, os.urandom(16))]))  # RC4 seulement
    cfg = KerberosConfig(realm="corp.local", service_account="svc-mcp", keytab=str(kt))
    with pytest.raises(kerberos.DelegationError, match="aucune clé AES"):
        kerberos.KerberosBroker(cfg)
