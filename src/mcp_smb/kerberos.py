"""Obtention de tickets cifs/ au nom d'un utilisateur par S4U2Self + S4U2Proxy.

Port de la logique de impacket/examples/getST.py (doS4U), réduit à ce qui
sert ici :

1. TGT du compte de service, obtenu avec la clé AES du keytab ;
2. S4U2Self : ticket de l'utilisateur vers le compte de service ;
3. S4U2Proxy : ticket de l'utilisateur vers cifs/<serveur>, avec PA-PAC-OPTIONS
   (resource-based constrained delegation), ce qui couvre RBCD et la
   délégation contrainte classique.

Le ticket est retourné en mémoire au format attendu par
SMBConnection.kerberosLogin(TGS=...). Aucun ccache n'est écrit sur disque.
"""

from __future__ import annotations

import datetime as dt
import logging
import random
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any

from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AP_REQ,
    AS_REP,
    TGS_REP,
    TGS_REQ,
    Authenticator,
    EncTGSRepPart,
    PA_FOR_USER_ENC,
    PA_PAC_OPTIONS,
    seq_set,
    seq_set_iter,
)
from impacket.krb5.asn1 import Ticket as TicketAsn1
from impacket.krb5.crypto import Key, _enctype_table, _HMACMD5
from impacket.krb5.kerberosv5 import KerberosError, getKerberosTGT, sendReceive
from impacket.krb5.keytab import Keytab
from impacket.krb5.types import KerberosTime, Principal, Ticket

from .auth import Identity
from .config import KerberosConfig

log = logging.getLogger(__name__)

_AES_TYPES = (constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value,
              constants.EncryptionTypes.aes128_cts_hmac_sha1_96.value)


class DelegationError(Exception):
    pass


@dataclass(frozen=True)
class ServiceTicket:
    """Ticket cifs/ d'un utilisateur, prêt pour kerberosLogin."""

    kdc_rep: bytes
    cipher: Any
    session_key: Key
    client_name: str     # cname canonique renvoyé par le KDC (sAMAccountName)
    client_realm: str
    end_time: float      # epoch UTC

    def as_tgs(self) -> dict[str, Any]:
        return {"KDC_REP": self.kdc_rep, "cipher": self.cipher, "sessionKey": self.session_key}


@dataclass
class _Tgt:
    kdc_rep: bytes
    cipher: Any
    session_key: Key
    obtained: float


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _tgs_ap_req(decoded_tgt, cipher, session_key) -> bytes:
    """AP-REQ du padata PA-TGS-REQ, construit à partir du TGT du service."""
    ticket = Ticket()
    ticket.from_asn1(decoded_tgt["ticket"])

    ap_req = AP_REQ()
    ap_req["pvno"] = 5
    ap_req["msg-type"] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    ap_req["ap-options"] = constants.encodeFlags([])
    seq_set(ap_req, "ticket", ticket.to_asn1)

    authenticator = Authenticator()
    authenticator["authenticator-vno"] = 5
    authenticator["crealm"] = str(decoded_tgt["crealm"])
    client = Principal()
    client.from_asn1(decoded_tgt, "crealm", "cname")
    seq_set(authenticator, "cname", client.components_to_asn1)
    now = _now()
    authenticator["cusec"] = now.microsecond
    authenticator["ctime"] = KerberosTime.to_asn1(now)

    # Key usage 7 : authenticator du TGS-REQ, chiffré avec la clé de session du TGT.
    encrypted = cipher.encrypt(session_key, 7, encoder.encode(authenticator), None)
    ap_req["authenticator"] = noValue
    ap_req["authenticator"]["etype"] = cipher.enctype
    ap_req["authenticator"]["cipher"] = encrypted
    return encoder.encode(ap_req)


class KerberosBroker:
    """Garde le TGT du service et un cache de tickets cifs/ par (utilisateur, serveur)."""

    def __init__(self, cfg: KerberosConfig):
        self._cfg = cfg
        self._realm = cfg.realm.upper()
        self._aes_key = self._load_key(cfg)
        self._tgt: _Tgt | None = None
        self._tgt_lock = threading.Lock()
        self._tickets: dict[tuple[str, str], ServiceTicket] = {}
        self._tickets_lock = threading.Lock()

    def _load_key(self, cfg: KerberosConfig) -> bytes:
        try:
            keytab = Keytab.loadFile(cfg.keytab)
        except OSError as exc:
            raise DelegationError(f"lecture du keytab {cfg.keytab} impossible : {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - format invalide (struct.error, etc.)
            raise DelegationError(f"keytab {cfg.keytab} illisible ou corrompu") from exc
        principal = f"{cfg.service_account}@{self._realm}"
        for enctype in _AES_TYPES:
            keyblock = keytab.getKey(principal, specificEncType=enctype)
            if keyblock is not None:
                # keyvalue est un CountedOctetString (longueur + données) : la clé est dans 'data'.
                return bytes(keyblock["keyvalue"]["data"])
        raise DelegationError(f"aucune clé AES pour {principal} dans {cfg.keytab}")

    # -- TGT du compte de service -------------------------------------------------

    def _service_tgt(self) -> _Tgt:
        with self._tgt_lock:
            if self._tgt and time.time() - self._tgt.obtained < self._cfg.tgt_refresh_seconds:
                return self._tgt
            principal = Principal(self._cfg.service_account,
                                  type=constants.PrincipalNameType.NT_PRINCIPAL.value)
            try:
                tgt, cipher, _old, session_key = getKerberosTGT(
                    principal, "", self._realm, b"", b"", self._aes_key, self._cfg.kdc)
            except KerberosError as exc:
                raise DelegationError(f"TGT du compte de service refusé : {exc}") from exc
            self._tgt = _Tgt(tgt, cipher, session_key, time.time())
            log.info("TGT obtenu pour %s@%s", self._cfg.service_account, self._realm)
            return self._tgt

    def _invalidate_tgt(self) -> None:
        with self._tgt_lock:
            self._tgt = None

    # -- S4U ----------------------------------------------------------------------

    def _s4u2self(self, tgt: _Tgt, decoded_tgt, user: Identity):
        if user.enterprise:
            name_type = constants.PrincipalNameType.NT_ENTERPRISE.value
            # Le '@' de l'UPN fait partie du nom, pas du realm : il est échappé.
            user_principal = Principal(user.name.replace("@", "\\@"), type=name_type)
        else:
            name_type = constants.PrincipalNameType.NT_PRINCIPAL.value
            user_principal = Principal(user.name, type=name_type)

        # MS-SFU 2.2.1 : checksum HMAC-MD5 (type 17) sur nom-type + nom + realm + "Kerberos".
        s4u_bytes = struct.pack("<I", name_type) + user.name.encode() + self._realm.encode() + b"Kerberos"
        checksum = _HMACMD5.checksum(tgt.session_key, 17, s4u_bytes)

        pa_for_user = PA_FOR_USER_ENC()
        seq_set(pa_for_user, "userName", user_principal.components_to_asn1)
        pa_for_user["userRealm"] = self._realm
        pa_for_user["cksum"] = noValue
        pa_for_user["cksum"]["cksumtype"] = int(constants.ChecksumTypes.hmac_md5.value)
        pa_for_user["cksum"]["checksum"] = checksum
        pa_for_user["auth-package"] = "Kerberos"

        req = TGS_REQ()
        req["pvno"] = 5
        req["msg-type"] = int(constants.ApplicationTagNumbers.TGS_REQ.value)
        req["padata"] = noValue
        req["padata"][0] = noValue
        req["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_TGS_REQ.value)
        req["padata"][0]["padata-value"] = _tgs_ap_req(decoded_tgt, tgt.cipher, tgt.session_key)
        req["padata"][1] = noValue
        req["padata"][1]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_FOR_USER.value)
        req["padata"][1]["padata-value"] = encoder.encode(pa_for_user)

        body = seq_set(req, "req-body")
        body["kdc-options"] = constants.encodeFlags([
            constants.KDCOptions.forwardable.value,
            constants.KDCOptions.renewable.value,
            constants.KDCOptions.canonicalize.value,
        ])
        service = Principal(self._cfg.service_account, type=constants.PrincipalNameType.NT_UNKNOWN.value)
        seq_set(body, "sname", service.components_to_asn1)
        body["realm"] = self._realm
        body["till"] = KerberosTime.to_asn1(_now() + dt.timedelta(days=1))
        body["nonce"] = random.getrandbits(31)
        seq_set_iter(body, "etype", (int(tgt.cipher.enctype),))

        reply = sendReceive(encoder.encode(req), self._realm, self._cfg.kdc)
        return decoder.decode(reply, asn1Spec=TGS_REP())[0]

    def _s4u2proxy(self, tgt: _Tgt, decoded_tgt, self_ticket_rep, spn: str) -> bytes:
        self_ticket = Ticket()
        self_ticket.from_asn1(self_ticket_rep["ticket"])

        pac_options = PA_PAC_OPTIONS()
        pac_options["flags"] = constants.encodeFlags(
            (constants.PAPacOptions.resource_based_constrained_delegation.value,))

        req = TGS_REQ()
        req["pvno"] = 5
        req["msg-type"] = int(constants.ApplicationTagNumbers.TGS_REQ.value)
        req["padata"] = noValue
        req["padata"][0] = noValue
        req["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_TGS_REQ.value)
        req["padata"][0]["padata-value"] = _tgs_ap_req(decoded_tgt, tgt.cipher, tgt.session_key)
        req["padata"][1] = noValue
        req["padata"][1]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_PAC_OPTIONS.value)
        req["padata"][1]["padata-value"] = encoder.encode(pac_options)

        body = seq_set(req, "req-body")
        body["kdc-options"] = constants.encodeFlags([
            constants.KDCOptions.cname_in_addl_tkt.value,
            constants.KDCOptions.canonicalize.value,
            constants.KDCOptions.forwardable.value,
            constants.KDCOptions.renewable.value,
        ])
        service = Principal(spn, type=constants.PrincipalNameType.NT_SRV_INST.value)
        seq_set(body, "sname", service.components_to_asn1)
        body["realm"] = self._realm
        seq_set_iter(body, "additional-tickets", (self_ticket.to_asn1(TicketAsn1()),))
        body["till"] = KerberosTime.to_asn1(_now() + dt.timedelta(days=1))
        body["nonce"] = random.getrandbits(31)
        # AES uniquement : pas de RC4 ni de DES pour le ticket de service.
        seq_set_iter(body, "etype", tuple(int(e) for e in _AES_TYPES))

        return sendReceive(encoder.encode(req), self._realm, self._cfg.kdc)

    def _request(self, user: Identity, server: str) -> ServiceTicket:
        tgt = self._service_tgt()
        decoded_tgt = decoder.decode(tgt.kdc_rep, asn1Spec=AS_REP())[0]
        spn = f"cifs/{server}"
        self_rep = self._s4u2self(tgt, decoded_tgt, user)
        reply = self._s4u2proxy(tgt, decoded_tgt, self_rep, spn)

        rep = decoder.decode(reply, asn1Spec=TGS_REP())[0]
        # Key usage 8 : partie chiffrée du TGS-REP, avec la clé de session du TGT.
        plain = tgt.cipher.decrypt(tgt.session_key, 8, rep["enc-part"]["cipher"])
        enc_part = decoder.decode(plain, asn1Spec=EncTGSRepPart())[0]
        keytype = int(enc_part["key"]["keytype"])
        session_key = Key(keytype, enc_part["key"]["keyvalue"].asOctets())

        client = Principal()
        client.from_asn1(rep, "crealm", "cname")
        end = KerberosTime.from_asn1(enc_part["endtime"]).replace(tzinfo=dt.timezone.utc)
        return ServiceTicket(
            kdc_rep=reply,
            cipher=_enctype_table[keytype],
            session_key=session_key,
            client_name="/".join(client.components),
            client_realm=str(rep["crealm"]),
            end_time=end.timestamp(),
        )

    def ticket_for(self, user: Identity, server: str) -> ServiceTicket:
        """Ticket cifs/<server> au nom de user (appel bloquant, à lancer dans un thread)."""
        cache_key = (user.name.lower(), server.lower())
        with self._tickets_lock:
            cached = self._tickets.get(cache_key)
        if cached and cached.end_time - time.time() > self._cfg.ticket_margin_seconds:
            return cached

        try:
            try:
                ticket = self._request(user, server)
            except KerberosError as exc:
                # TGT expiré côté KDC : on retente une fois avec un TGT neuf.
                if exc.getErrorCode() != constants.ErrorCodes.KRB_AP_ERR_TKT_EXPIRED.value:
                    raise
                self._invalidate_tgt()
                ticket = self._request(user, server)
        except KerberosError as exc:
            raise DelegationError(f"délégation refusée pour {user.name} vers cifs/{server} : {exc}") from exc

        log.info("ticket cifs/%s obtenu pour %s@%s", server, ticket.client_name, ticket.client_realm)
        with self._tickets_lock:
            self._tickets[cache_key] = ticket
        return ticket
