"""Authenticated encryption for secrets at rest (AES-256-GCM) with key rotation.

Each ciphertext records the id of the key that sealed it, so old secrets stay
readable after the active key changes. The associated data binds a ciphertext
to its organization and secret id: a row copied to another tenant will not open.
"""

import base64
import binascii
import os
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import SecretStr

from agentsec.core.errors import InvalidInputError

KEY_BYTES = 32
NONCE_BYTES = 12


@dataclass(frozen=True)
class Sealed:
    key_id: str
    nonce: bytes
    ciphertext: bytes


class Keyring:
    def __init__(self, keys: Mapping[str, SecretStr], active_key_id: str) -> None:
        self._keys = {key_id: _decode_key(key_id, value) for key_id, value in keys.items()}
        if active_key_id not in self._keys:
            raise InvalidInputError(f"active key '{active_key_id}' is not in the keyring")
        self.active_key_id = active_key_id

    def seal(self, plaintext: str, associated_data: bytes) -> Sealed:
        nonce = os.urandom(NONCE_BYTES)
        cipher = AESGCM(self._keys[self.active_key_id])
        return Sealed(self.active_key_id, nonce, cipher.encrypt(nonce, plaintext.encode(), associated_data))

    def open(self, sealed: Sealed, associated_data: bytes) -> str:
        key = self._keys.get(sealed.key_id)
        if key is None:
            raise InvalidInputError(f"secret was sealed with key '{sealed.key_id}', which is no longer configured")
        try:
            return AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, associated_data).decode()
        except InvalidTag as exc:
            raise InvalidInputError("secret could not be decrypted with its key") from exc

    def needs_rotation(self, sealed: Sealed) -> bool:
        return sealed.key_id != self.active_key_id


def _decode_key(key_id: str, value: SecretStr) -> bytes:
    try:
        raw = base64.b64decode(value.get_secret_value(), validate=True)
    except binascii.Error as exc:
        raise InvalidInputError(f"key '{key_id}' is not valid base64") from exc
    if len(raw) != KEY_BYTES:
        raise InvalidInputError(f"key '{key_id}' must be {KEY_BYTES} bytes")
    return raw


def generate_key() -> str:
    return base64.b64encode(os.urandom(KEY_BYTES)).decode()
