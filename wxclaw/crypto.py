"""AES-128-ECB (PKCS#7) and WeChat CDN media key helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_BLOCK_BITS = 128
AES_KEY_BYTES = 16
_HEX_CHARS = frozenset(b"0123456789abcdefABCDEF")


def aes_ecb_padded_size(plaintext_size: int) -> int:
    """Compute ciphertext byte length after PKCS#7 padding to 16-byte boundary."""
    if plaintext_size < 0:
        raise ValueError("plaintext_size must be non-negative")
    return ((plaintext_size // AES_KEY_BYTES) + 1) * AES_KEY_BYTES


def md5_hex(data: bytes) -> str:
    """Return lowercase hexadecimal MD5 digest of plaintext bytes."""
    return hashlib.md5(data).hexdigest()


def encrypt_aes_128_ecb(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt bytes with AES-128-ECB and PKCS#7 padding."""
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES-128 key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    padder = padding.PKCS7(AES_BLOCK_BITS).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def decrypt_aes_128_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt bytes with AES-128-ECB and strip PKCS#7 padding."""
    if len(key) != AES_KEY_BYTES:
        raise ValueError(f"AES-128 key must be {AES_KEY_BYTES} bytes, got {len(key)}")
    if not ciphertext or len(ciphertext) % AES_KEY_BYTES != 0:
        raise ValueError(
            f"AES-128-ECB ciphertext length must be a positive multiple of {AES_KEY_BYTES}, got {len(ciphertext)}"
        )
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(AES_BLOCK_BITS).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def parse_inbound_aes_key(
    *,
    hex_key: str | None = None,
    media_aes_key_b64: str | None = None,
) -> bytes | None:
    """Decode inbound WeChat CDN AES-128 key into 16 raw bytes.

    Precedence matches Tencent/openclaw-weixin:
    1. `hex_key` (`image_item.aeskey`, 32 hex chars -> 16 raw bytes)
    2. `media_aes_key_b64` (`media.aes_key`, base64 of either 16 raw bytes or 32 ASCII hex chars)
    """
    if hex_key and hex_key.strip():
        cleaned = hex_key.strip()
        if len(cleaned) != 32:
            raise ValueError(f"Inbound hex AES key must be 32 hex chars, got length {len(cleaned)}")
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError("Inbound hex AES key contains non-hex characters") from exc

    if media_aes_key_b64 and media_aes_key_b64.strip():
        try:
            decoded = base64.b64decode(media_aes_key_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Inbound base64 AES key is malformed") from exc
        if len(decoded) == AES_KEY_BYTES:
            return decoded
        if len(decoded) == 32 and all(b in _HEX_CHARS for b in decoded):
            return bytes.fromhex(decoded.decode("ascii"))
        raise ValueError(
            f"Inbound base64 AES key must decode to 16 raw bytes or 32 ASCII hex chars, got {len(decoded)} bytes"
        )

    return None


def encode_outbound_aes_key(aeskey_raw: bytes) -> tuple[str, str]:
    """Return `(aeskey_hex, cdn_media_aes_key_b64)` for outbound CDN uploads.

    Per Tencent/openclaw-weixin (`upload.ts` + `send.ts`), `getuploadurl` receives the
    32-character hex string in `aeskey`, while `CDNMedia.aes_key` in `sendmessage`
    receives `base64(ascii(aeskey_hex))`.
    """
    if len(aeskey_raw) != AES_KEY_BYTES:
        raise ValueError(f"AES-128 key must be {AES_KEY_BYTES} bytes, got {len(aeskey_raw)}")
    aeskey_hex = aeskey_raw.hex()
    aes_key_b64 = base64.b64encode(aeskey_hex.encode("ascii")).decode("ascii")
    return aeskey_hex, aes_key_b64
