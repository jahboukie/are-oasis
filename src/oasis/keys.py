"""Ed25519 signing keys, one per agent.

Phase 1 stores keys as unencrypted PEM files under OASIS_HOME/keys with owner-only
permissions where the OS supports it. Production deployments should swap KeyStore for
an OS keyring or HSM implementation (see PLAN.md, L6).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def fingerprint(pub_raw: bytes) -> str:
    return hashlib.sha256(pub_raw).hexdigest()[:16]


class Signer:
    def __init__(self, name: str, key: Ed25519PrivateKey):
        self.name = name
        self._key = key
        self.public_raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def pubkey_hex(self) -> str:
        return self.public_raw.hex()

    @property
    def fpr(self) -> str:
        return fingerprint(self.public_raw)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


def verify_signature(pubkey_hex: str, signature_hex: str, data: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex)).verify(
            bytes.fromhex(signature_hex), data
        )
        return True
    except (InvalidSignature, ValueError):
        return False


class KeyStore:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        return self.dir / f"{name.lower()}.pem"

    def exists(self, name: str) -> bool:
        return self._path(name).exists()

    def create(self, name: str) -> Signer:
        path = self._path(name)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # O_EXCL: never silently replace an existing identity's key.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        return Signer(name, key)

    def load(self, name: str) -> Signer:
        pem = self._path(name).read_bytes()
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"key for {name!r} is not Ed25519")
        return Signer(name, key)
