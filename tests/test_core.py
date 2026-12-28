from __future__ import annotations

import io
import zipfile
import numpy as np
import pytest
from PIL import Image

from stegosafety.core import CapacityError, DecryptionError, InvalidStegoImageError, V2_SENTINEL, MAX_V1_ENVELOPE_BYTES, decode_png, encode_png, inspect_png

PASSWORD = "correct horse battery staple"


def make_png(width: int = 800, height: int = 800, mode: str = "RGB") -> bytes:
    if mode == "RGBA":
        array = np.zeros((height, width, 4), dtype=np.uint8)
        array[:, :, 0], array[:, :, 1], array[:, :, 2], array[:, :, 3] = 80, 120, 160, 255
    else:
        array = np.full((height, width, 3), [80, 120, 160], dtype=np.uint8)
    output = io.BytesIO()
    Image.fromarray(array).save(output, format="PNG")
    return output.getvalue()


def test_text_round_trip_and_inspection() -> None:
    source = make_png(mode="RGBA")
    secret = "ASCENT StegoSafety: confidential test message 🔐".encode()
    stego, stats = encode_png(source, secret, PASSWORD, {"kind": "text", "filename": "message.txt", "media_type": "text/plain"})
    recovered = decode_png(stego, PASSWORD)
    assert recovered.data == secret
    assert recovered.metadata["kind"] == "text"
    assert stats["payload_bytes"] == len(secret)
    report = inspect_png(stego)
    assert report["supported_stegosafety_envelope_found"] is True
    assert report["format"] == "PNG"


def test_binary_file_round_trip() -> None:
    binary = bytes(range(256)) * 7
    stego, _ = encode_png(make_png(), binary, PASSWORD, {"kind": "file", "filename": "sample.dat", "media_type": "application/octet-stream"})
    recovered = decode_png(stego, PASSWORD)
    assert recovered.data == binary
    assert recovered.metadata["filename"] == "sample.dat"


def test_wrong_passphrase_is_rejected() -> None:
    stego, _ = encode_png(make_png(), b"private data", PASSWORD, {"kind": "text"})
    with pytest.raises(DecryptionError):
        decode_png(stego, "this is the wrong passphrase")


def test_capacity_is_checked_before_processing() -> None:
    with pytest.raises(CapacityError):
        encode_png(make_png(64, 64), b"x" * 3000, PASSWORD, {"kind": "file"})


def test_ciphertext_tampering_is_rejected() -> None:
    from stegosafety.core import HEADER
    stego, _ = encode_png(make_png(), b"tamper test", PASSWORD, {"kind": "text"})
    image = Image.open(io.BytesIO(stego)).convert("RGB")
    array = np.array(image, copy=True)
    channel_index = 32 + HEADER.size * 8
    pixel_index, channel = divmod(channel_index, 3)
    y, x = divmod(pixel_index, image.width)
    array[y, x, channel] ^= 1
    output = io.BytesIO()
    Image.fromarray(array).save(output, format="PNG")
    with pytest.raises(DecryptionError):
        decode_png(output.getvalue(), PASSWORD)



def test_multi_file_bundle_round_trip_preserves_archive_bytes() -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("notes/readme.txt", "ASCENT bundle test")
        bundle.writestr("data/sample.json", '{"secure": true}')
        bundle.writestr("media/pixel.bin", bytes(range(64)))
    source = archive.getvalue()
    stego, stats = encode_png(
        make_png(), source, PASSWORD,
        {"kind": "bundle", "filename": "ascent-stegosafety-bundle.zip", "media_type": "application/zip"},
    )
    recovered = decode_png(stego, PASSWORD)
    assert recovered.data == source
    assert recovered.metadata["kind"] == "bundle"
    assert recovered.metadata["media_type"] == "application/zip"
    assert stats["payload_bytes"] == len(source)
    with zipfile.ZipFile(io.BytesIO(recovered.data)) as bundle:
        assert bundle.namelist() == ["notes/readme.txt", "data/sample.json", "media/pixel.bin"]
        assert bundle.read("data/sample.json") == b'{"secure": true}'


def test_v2_sentinel_margin_is_above_maximum_v1_capacity() -> None:
    assert V2_SENTINEL > MAX_V1_ENVELOPE_BYTES


def test_v2_sentinel_round_trip() -> None:
    from stegosafety.core import _open_png, _extract_v2_envelope
    stego, _ = encode_png(make_png(), b"V2 authenticated metadata", PASSWORD, {"kind": "text"})
    envelope = _extract_v2_envelope(_open_png(stego))
    assert envelope[4] == 2
    assert decode_png(stego, PASSWORD).data == b"V2 authenticated metadata"


def test_synthetic_v1_length_prefix_leading_0x02_is_not_byte_dispatched() -> None:
    from stegosafety.core import LENGTH_PREFIX
    synthetic = LENGTH_PREFIX.pack(0x02000000)
    assert synthetic[0] == 0x02
    assert LENGTH_PREFIX.unpack(synthetic)[0] > MAX_V1_ENVELOPE_BYTES
    carrier = Image.open(io.BytesIO(make_png(32, 32))).convert("RGB")
    pixels = np.array(carrier, copy=True).reshape(-1)
    bits = np.unpackbits(np.frombuffer(synthetic, dtype=np.uint8), bitorder="big")
    pixels[:32] = (pixels[:32] & 0xFE) | bits
    carrier = Image.fromarray(pixels.reshape(32, 32, 3))
    output = io.BytesIO()
    carrier.save(output, format="PNG")
    with pytest.raises(InvalidStegoImageError, match="Corrupt/ambiguous StegoSafety header"):
        decode_png(output.getvalue(), PASSWORD)

    
def test_legacy_v1_envelope_remains_decodable() -> None:
    import os
    from stegosafety.core import (
        HEADER, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM,
        KDF_ID_ARGON2ID, CIPHER_ID_XCHACHA20_POLY1305, MAGIC,
        _make_plaintext, _derive_key, _embed, aead_encrypt,
    )
    image = Image.open(io.BytesIO(make_png())).convert("RGB")
    salt, nonce = os.urandom(16), os.urandom(24)
    header = HEADER.pack(
        MAGIC, 1, KDF_ID_ARGON2ID, CIPHER_ID_XCHACHA20_POLY1305, 0,
        salt, nonce, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM,
    )
    plaintext = _make_plaintext(b"legacy V1 fixture", {"kind": "text"})
    key = _derive_key(PASSWORD, salt, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM)
    envelope = header + aead_encrypt(plaintext, header, nonce, key)
    legacy_png = _embed(image, envelope)
    assert decode_png(legacy_png, PASSWORD).data == b"legacy V1 fixture"
