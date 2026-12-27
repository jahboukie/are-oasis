"""A minimal in-process RFC 3161 Timestamp Authority for offline tests."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from asn1crypto import cms, tsp
from asn1crypto import x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


_KEY = None


def _shared_key():
    """One RSA key per test process: generating a 2048-bit key takes 0.1-0.5 s, and the `tsa`
    fixture builds a FakeTSA for nearly every test. Each FakeTSA still issues its own certificate."""
    global _KEY
    if _KEY is None:
        _KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _KEY


class FakeTSA:
    def __init__(self, tamper: str | None = None, eku: bool = True):
        self.key = _shared_key()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OASIS Test TSA")])
        now = datetime.now(timezone.utc)
        b = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
        )
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        self.cert = b.sign(self.key, hashes.SHA256())
        self.cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        self.tamper = tamper
        self.serial = 0
        self.calls = 0

    def transport(self, url: str, data: bytes, timeout: float) -> bytes:
        self.calls += 1
        req = tsp.TimeStampReq.load(data)
        self.serial += 1
        imprint = req["message_imprint"]
        if self.tamper == "imprint":
            imprint = tsp.MessageImprint(
                {"hash_algorithm": {"algorithm": "sha256"}, "hashed_message": b"\x00" * 32}
            )
        nonce = req["nonce"].native
        if self.tamper == "nonce":
            nonce += 1
        tst = tsp.TSTInfo(
            {
                "version": "v1",
                "policy": "1.2.3.4.5",
                "message_imprint": imprint,
                "serial_number": self.serial,
                "gen_time": datetime.now(timezone.utc).replace(microsecond=0),
                "nonce": nonce,
            }
        )
        tst_der = tst.dump()
        acert = ax509.Certificate.load(self.cert_der)
        signed_attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
                cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(tst_der).digest()]}),
            ]
        )
        sig = self.key.sign(signed_attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
        if self.tamper == "signature":
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        si = cms.SignerInfo(
            {
                "version": "v1",
                "sid": cms.SignerIdentifier(
                    {
                        "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                            {"issuer": acert.issuer, "serial_number": acert.serial_number}
                        )
                    }
                ),
                "digest_algorithm": {"algorithm": "sha256"},
                "signed_attrs": signed_attrs,
                "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
                "signature": sig,
            }
        )
        sd = cms.SignedData(
            {
                "version": "v3",
                "digest_algorithms": [{"algorithm": "sha256"}],
                "encap_content_info": {"content_type": "tst_info", "content": tst},
                "certificates": [acert],
                "signer_infos": [si],
            }
        )
        ci = cms.ContentInfo({"content_type": "signed_data", "content": sd})
        if self.tamper == "refuse":
            # TimeStampResp { status PKIStatusInfo { status rejection(2) } }, no token.
            return bytes.fromhex("3005" "3003" "020102")
        return tsp.TimeStampResp({"status": {"status": "granted"}, "time_stamp_token": ci}).dump()


def offline_transport(url: str, data: bytes, timeout: float) -> bytes:
    raise OSError("network unreachable (test)")
