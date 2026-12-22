"""RFC 3161 Time-Stamp Protocol client.

Only a SHA-256 digest is ever sent to the Timestamp Authority. Responses are checked for:
  * PKI status granted / granted-with-mods;
  * message imprint == the digest we sent, and nonce == the nonce we sent;
  * the CMS signature over the signed attributes, using the TSA certificate embedded in
    the token, plus messageDigest == hash(TSTInfo) and contentType == id-ct-TSTInfo;
  * the signing certificate carries the timeStamping extended key usage and was valid at
    genTime.

Trust in the TSA's *root* is out of scope here: auditors check the chain with
`openssl ts -verify -in <seq>.tsr -queryfile <seq>.tsq -CAfile <tsa roots>`.
"""

from __future__ import annotations

import hashlib
import secrets
import urllib.request
from dataclasses import dataclass
from typing import Callable

from asn1crypto import algos, cms, core, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

Transport = Callable[[str, bytes, float], bytes]

_HASHES = {
    "sha1": hashes.SHA1,
    "sha224": hashes.SHA224,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}


class TSAError(Exception):
    pass


@dataclass
class TimestampInfo:
    gen_time: str
    serial: int
    policy: str
    tsa_subject: str
    tsa_cert_sha256: str
    hash_alg: str


def build_request(digest: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    nonce = nonce if nonce is not None else secrets.randbits(63)
    req = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": tsp.MessageImprint(
                {
                    "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                    "hashed_message": digest,
                }
            ),
            "nonce": nonce,
            "cert_req": True,
        }
    )
    return req.dump(), nonce


def http_transport(url: str, data: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/timestamp-query", "User-Agent": "oasis-are/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed TSA URLs
        ctype = resp.headers.get("Content-Type", "")
        body = resp.read()
    if "timestamp-reply" not in ctype and not body.startswith(b"\x30"):
        raise TSAError(f"unexpected response type {ctype!r}")
    return body


def _token_parts(tsr: bytes):
    try:
        return _token_parts_unchecked(tsr)
    except TSAError:
        raise
    except Exception as exc:  # noqa: BLE001 - any ASN.1 failure means an unusable token
        raise TSAError(f"malformed TSA response: {type(exc).__name__}: {exc}") from exc


def _token_parts_unchecked(tsr: bytes):
    # Read the status generically first: asn1crypto's TimeStampResp treats the token as
    # mandatory, but RFC 3161 rejections legitimately omit it.
    psi = tsp.PKIStatusInfo.load(core.Sequence.load(tsr)[0].dump())
    status = psi["status"].native
    if status not in ("granted", "granted_with_mods"):
        text = psi["status_string"].native if psi["status_string"] else None
        raise TSAError(f"TSA refused: {status} {text or ''}".strip())
    resp = tsp.TimeStampResp.load(tsr)
    token = resp["time_stamp_token"]
    if token["content_type"].native != "signed_data":
        raise TSAError("timestamp token is not CMS SignedData")
    sd = token["content"]
    eci = sd["encap_content_info"]
    if eci["content_type"].native != "tst_info":
        raise TSAError("token content is not TSTInfo")
    tst_der = eci["content"].contents
    tst = tsp.TSTInfo.load(tst_der)
    return sd, tst, tst_der


def imprint_of(tsr: bytes) -> bytes:
    _, tst, _ = _token_parts(tsr)
    return tst["message_imprint"]["hashed_message"].native


def _find_cert(sd: cms.SignedData, sid: cms.SignerIdentifier):
    for choice in sd["certificates"] or []:
        if choice.name != "certificate":
            continue
        cert = choice.chosen
        if sid.name == "issuer_and_serial_number":
            ias = sid.chosen
            if cert.issuer == ias["issuer"] and cert.serial_number == ias["serial_number"].native:
                return cert
        elif sid.name == "subject_key_identifier":
            if cert.key_identifier == sid.chosen.native:
                return cert
    raise TSAError("TSA signing certificate not included in token (cert_req ignored?)")


def verify_response(tsr: bytes, digest: bytes, nonce: int | None = None) -> TimestampInfo:
    sd, tst, tst_der = _token_parts(tsr)

    imprint = tst["message_imprint"]
    if imprint["hashed_message"].native != digest:
        raise TSAError("message imprint does not match the submitted digest")
    if nonce is not None and tst["nonce"].native != nonce:
        raise TSAError("nonce mismatch (possible replayed response)")

    if len(sd["signer_infos"]) != 1:
        raise TSAError("expected exactly one signer")
    si = sd["signer_infos"][0]
    dalg = si["digest_algorithm"]["algorithm"].native
    if dalg not in _HASHES:
        raise TSAError(f"unsupported digest algorithm {dalg}")
    attrs = si["signed_attrs"]
    if not attrs:
        raise TSAError("token has no signed attributes")
    found = {a["type"].native: a["values"][0] for a in attrs}
    if found.get("content_type") is None or found["content_type"].native != "tst_info":
        raise TSAError("signed contentType attribute is not TSTInfo")
    md = found.get("message_digest")
    if md is None or md.native != hashlib.new(dalg, tst_der).digest():
        raise TSAError("signed messageDigest does not match TSTInfo")

    cert_asn1 = _find_cert(sd, si["sid"])
    cert = x509.load_der_x509_certificate(cert_asn1.dump())
    # Signed attributes are signed as an explicit SET OF, not the [0] IMPLICIT form.
    signed_bytes = b"\x31" + attrs.dump()[1:]
    signature = si["signature"].native
    salg = si["signature_algorithm"]
    sname = salg["algorithm"].native
    h = _HASHES[dalg]()
    pub = cert.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            if sname == "rsassa_pss":
                params = salg["parameters"]
                ph = _HASHES[params["hash_algorithm"]["algorithm"].native]()
                pad = padding.PSS(mgf=padding.MGF1(ph), salt_length=params["salt_length"].native)
                pub.verify(signature, signed_bytes, pad, ph)
            else:
                if "_" in sname and sname.split("_")[0] in _HASHES:  # e.g. sha256_rsa
                    h = _HASHES[sname.split("_")[0]]()
                pub.verify(signature, signed_bytes, padding.PKCS1v15(), h)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            if "_" in sname and sname.split("_")[0] in _HASHES:  # e.g. sha384_ecdsa
                h = _HASHES[sname.split("_")[0]]()
            pub.verify(signature, signed_bytes, ec.ECDSA(h))
        else:
            raise TSAError(f"unsupported TSA key type {type(pub).__name__}")
    except InvalidSignature as exc:
        raise TSAError("TSA signature over the timestamp token is invalid") from exc

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise TSAError("TSA certificate lacks extended key usage") from exc
    if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
        raise TSAError("TSA certificate is not authorised for timeStamping")

    gen_time = tst["gen_time"].native
    if not (cert.not_valid_before_utc <= gen_time <= cert.not_valid_after_utc):
        raise TSAError("TSA certificate was not valid at genTime")

    return TimestampInfo(
        gen_time=gen_time.isoformat(),
        serial=tst["serial_number"].native,
        policy=tst["policy"].native,
        tsa_subject=cert.subject.rfc4514_string(),
        tsa_cert_sha256=hashlib.sha256(cert_asn1.dump()).hexdigest(),
        hash_alg=imprint["hash_algorithm"]["algorithm"].native,
    )


def request_timestamp(
    url: str, digest: bytes, timeout: float = 10.0, transport: Transport | None = None
) -> tuple[bytes, bytes, TimestampInfo]:
    """Returns (tsq, tsr, info). Raises TSAError or OSError."""
    tsq, nonce = build_request(digest)
    tsr = (transport or http_transport)(url, tsq, timeout)
    info = verify_response(tsr, digest, nonce)
    return tsq, tsr, info
