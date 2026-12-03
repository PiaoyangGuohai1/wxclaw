"""Unit tests for AES-128-ECB (PKCS#7) and WeChat CDN media key encoding/decoding."""

from __future__ import annotations

import base64
import os

import pytest

from wxclaw.crypto import (
    aes_ecb_padded_size,
    decrypt_aes_128_ecb,
    encode_outbound_aes_key,
    encrypt_aes_128_ecb,
    md5_hex,
    parse_inbound_aes_key,
)


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33, 4096])
def test_aes_128_ecb_pkcs7_roundtrip_and_padded_size(size: int) -> None:
    key = bytes(range(16))
    plaintext = os.urandom(size)
    ciphertext = encrypt_aes_128_ecb(plaintext, key)
    assert len(ciphertext) == aes_ecb_padded_size(size)
    assert len(ciphertext) % 16 == 0
    assert decrypt_aes_128_ecb(ciphertext, key) == plaintext


def test_aes_key_validation_and_corrupted_ciphertext() -> None:
    with pytest.raises(ValueError, match="16 bytes"):
        encrypt_aes_128_ecb(b"hello", b"short")

    with pytest.raises(ValueError, match="multiple of 16"):
        decrypt_aes_128_ecb(b"not16bytes", bytes(16))


def test_inbound_aes_key_formats_and_precedence() -> None:
    raw_16 = bytes.fromhex("00112233445566778899aabbccddeeff")
    other_16 = bytes.fromhex("ffeeddccbbaa99887766554433221100")

    # 1. image_item.aeskey (hex) takes precedence over media.aes_key
    b64_other = base64.b64encode(other_16).decode("ascii")
    resolved = parse_inbound_aes_key(
        hex_key="00112233445566778899aabbccddeeff",
        media_aes_key_b64=b64_other,
    )
    assert resolved == raw_16

    # 2. base64(raw 16 bytes)
    b64_raw = base64.b64encode(raw_16).decode("ascii")
    assert parse_inbound_aes_key(media_aes_key_b64=b64_raw) == raw_16

    # 3. base64(32-char ASCII hex string) — used by file/voice/video & outbound senders
    aeskey_hex, outbound_b64 = encode_outbound_aes_key(raw_16)
    assert aeskey_hex == "00112233445566778899aabbccddeeff"
    assert base64.b64decode(outbound_b64) == aeskey_hex.encode("ascii")
    assert parse_inbound_aes_key(media_aes_key_b64=outbound_b64) == raw_16

    # 4. Missing key returns None
    assert parse_inbound_aes_key() is None


def test_md5_hex() -> None:
    assert md5_hex(b"abc") == "900150983cd24fb0d6963f7d28e17f72"
