"""Terminal ASCII QR renderer and pure-stdlib temporary PNG writer."""

from __future__ import annotations

import io
import os
import struct
import zlib
from pathlib import Path

import qrcode

DEFAULT_QR_PNG_PATH = Path("/tmp/wxclaw-login-qr.png")


def build_qr_matrix(data: str, *, border: int = 2) -> list[list[bool]]:
    if not data:
        raise ValueError("QR content must be non-empty")
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.get_matrix()


def render_ascii_qr(data: str) -> str:
    """Render a compact half-block Unicode QR code suitable for terminal scanning."""
    if not data:
        raise ValueError("QR content must be non-empty")
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=2,
    )
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    return buf.getvalue()


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_matrix_png(matrix: list[list[bool]], *, scale: int = 8) -> bytes:
    """Encode a boolean QR matrix (True=dark, False=light) into an 8-bit grayscale PNG."""
    if not matrix or not matrix[0]:
        raise ValueError("QR matrix is empty")
    height = len(matrix) * scale
    width = len(matrix[0]) * scale

    rows = bytearray()
    for module_row in matrix:
        pixel_row = bytearray(1 + width)
        pixel_row[0] = 0  # filter type 0 (None)
        pos = 1
        for is_dark in module_row:
            val = 0x00 if is_dark else 0xFF
            pixel_row[pos : pos + scale] = bytes([val]) * scale
            pos += scale
        for _ in range(scale):
            rows.extend(pixel_row)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    compressed = zlib.compress(bytes(rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def write_qr_png(data: str, path: Path = DEFAULT_QR_PNG_PATH, *, scale: int = 8) -> Path:
    """Write QR code as a temporary chmod-600 PNG file."""
    matrix = build_qr_matrix(data, border=4)
    png_bytes = encode_matrix_png(matrix, scale=scale)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(png_bytes)
    return path


def cleanup_qr_png(path: Path = DEFAULT_QR_PNG_PATH) -> None:
    """Best-effort cleanup of temporary QR PNG file."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
