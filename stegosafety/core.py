from __future__ import annotations

import io
import json
import os
import re
import struct
import unicodedata
import warnings
from dataclasses import dataclass
from pathlib import PurePath
from typing import Any

import numpy as np
from argon2.low_level import Type, hash_secret_raw
from PIL import Image, UnidentifiedImageError

from .crypto import decrypt as aead_decrypt
from .crypto import encrypt as aead_encrypt

MAGIC = b"ASTG"
FORMAT_VERSION = 1
KDF_ID_ARGON2ID = 1
CIPHER_ID_XCHACHA20_POLY1305 = 1
HEADER = struct.Struct(">4sBBBB16s24sIIB")
LENGTH_PREFIX = struct.Struct(">I")
KDF_MEMORY_KIB = 64 * 1024
KDF_TIME_COST = 3
KDF_PARALLELISM = 1
MIN_ACCEPTED_KDF_MEMORY_KIB = 32 * 1024
MAX_ACCEPTED_KDF_MEMORY_KIB = 256 * 1024
MAX_ACCEPTED_KDF_TIME_COST = 6
MAX_IMAGE_BYTES = 15 * 1024 * 1024
MAX_IMAGE_PIXELS = 20_000_000
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_METADATA_BYTES = 2048
MIN_PASSWORD_LENGTH = 12
AEAD_TAG_BYTES = 16
V2_SENTINEL = 0xFFFFFFFF
MAX_V1_ENVELOPE_BYTES = (MAX_IMAGE_PIXELS * 3) // 8 - LENGTH_PREFIX.size
assert V2_SENTINEL > MAX_V1_ENVELOPE_BYTES, "V2 sentinel collides with maximum V1 capacity"


class StegoSafetyError(Exception):
    """Base class for expected processing errors."""


class InvalidImageError(StegoSafetyError):
    pass


class CapacityError(StegoSafetyError):
    pass


class InvalidStegoImageError(StegoSafetyError):
    pass


class DecryptionError(StegoSafetyError):
    pass


@dataclass(frozen=True)
class DecodedPayload:
    data: bytes
    metadata: dict[str, str]


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str):
        raise StegoSafetyError("Passphrase must be text.")
    normalized = unicodedata.normalize("NFC", password)
    if len(normalized) < MIN_PASSWORD_LENGTH:
        raise StegoSafetyError(f"Use a passphrase of at least {MIN_PASSWORD_LENGTH} characters.")
    if len(normalized.encode("utf-8")) > 1024:
        raise StegoSafetyError("Passphrase is too long.")
    return normalized.encode("utf-8")


def _derive_key(password: str, salt: bytes, memory_kib: int, time_cost: int, parallelism: int) -> bytes:
    if not MIN_ACCEPTED_KDF_MEMORY_KIB <= memory_kib <= MAX_ACCEPTED_KDF_MEMORY_KIB:
        raise InvalidStegoImageError("Unsupported or unsafe key-derivation parameters.")
    if not 1 <= time_cost <= MAX_ACCEPTED_KDF_TIME_COST or parallelism != 1:
        raise InvalidStegoImageError("Unsupported or unsafe key-derivation parameters.")
    try:
        return hash_secret_raw(
            secret=_password_bytes(password), salt=salt, time_cost=time_cost,
            memory_cost=memory_kib, parallelism=parallelism, hash_len=32, type=Type.ID,
        )
    except StegoSafetyError:
        raise
    except Exception as exc:
        raise StegoSafetyError("Key derivation failed.") from exc


def _clean_filename(value: str | None) -> str:
    name = PurePath((value or "recovered.bin").replace("\\", "/")).name
    name = "".join(ch for ch in name if ch.isprintable() and ch not in "\\\x00")
    name = name.strip(" .")[:180]
    return name or "recovered.bin"


def _clean_media_type(value: str | None) -> str:
    candidate = (value or "application/octet-stream").strip()[:120]
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}(?:; charset=[A-Za-z0-9._-]{1,40})?", candidate):
        return candidate
    return "application/octet-stream"


def _make_plaintext(data: bytes, metadata: dict[str, Any]) -> bytes:
    if len(data) > MAX_PAYLOAD_BYTES:
        raise StegoSafetyError(f"Payload exceeds the {MAX_PAYLOAD_BYTES // (1024 * 1024)} MiB limit.")
    safe_metadata = {
        "kind": str(metadata.get("kind", "file"))[:16],
        "filename": _clean_filename(str(metadata.get("filename", "recovered.bin"))),
        "media_type": _clean_media_type(str(metadata.get("media_type", "application/octet-stream"))),
    }
    if safe_metadata["kind"] not in {"text", "file", "bundle"}:
        raise StegoSafetyError("Payload kind must be 'text' or 'file'.")
    encoded = json.dumps(safe_metadata, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_METADATA_BYTES:
        raise StegoSafetyError("Payload metadata is too large.")
    return struct.pack(">H", len(encoded)) + encoded + data


def _parse_plaintext(plaintext: bytes) -> DecodedPayload:
    if len(plaintext) < 2:
        raise DecryptionError("Unable to recover payload metadata.")
    metadata_length = struct.unpack(">H", plaintext[:2])[0]
    if metadata_length == 0 or metadata_length > MAX_METADATA_BYTES or len(plaintext) < 2 + metadata_length:
        raise DecryptionError("Unable to recover payload metadata.")
    try:
        metadata = json.loads(plaintext[2:2 + metadata_length].decode("utf-8"))
        if not isinstance(metadata, dict):
            raise ValueError("metadata is not an object")
        safe = {
            "kind": str(metadata.get("kind", "file"))[:16],
            "filename": _clean_filename(str(metadata.get("filename", "recovered.bin"))),
            "media_type": _clean_media_type(str(metadata.get("media_type", "application/octet-stream"))),
        }
        if safe["kind"] not in {"text", "file", "bundle"}:
            raise ValueError("unsupported payload kind")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise DecryptionError("Unable to recover payload metadata.") from exc
    return DecodedPayload(data=plaintext[2 + metadata_length:], metadata=safe)


def _open_png(image_bytes: bytes) -> Image.Image:
    if not isinstance(image_bytes, bytes) or not image_bytes:
        raise InvalidImageError("No image data was provided.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise InvalidImageError(f"PNG exceeds the {MAX_IMAGE_BYTES // (1024 * 1024)} MiB upload limit.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            probe = Image.open(io.BytesIO(image_bytes))
            if probe.format != "PNG":
                raise InvalidImageError("Only PNG carrier images are supported.")
            width, height = probe.size
            if width < 1 or height < 1 or width * height > MAX_IMAGE_PIXELS:
                raise InvalidImageError("Image dimensions exceed the configured safety limit.")
            probe.verify()
            image = Image.open(io.BytesIO(image_bytes))
            image.load()
            has_alpha = "A" in image.getbands() or "transparency" in image.info
            return image.convert("RGBA" if has_alpha else "RGB")
    except InvalidImageError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, Image.DecompressionBombWarning, ValueError) as exc:
        raise InvalidImageError("The uploaded file is not a valid, safely decodable PNG image.") from exc


def _capacity_bytes(image: Image.Image) -> int:
    return max(0, (image.width * image.height * 3) // 8 - LENGTH_PREFIX.size)


def _embed(image: Image.Image, envelope: bytes) -> bytes:
    frame = LENGTH_PREFIX.pack(len(envelope)) + envelope
    bits = np.unpackbits(np.frombuffer(frame, dtype=np.uint8), bitorder="big")
    array = np.array(image, dtype=np.uint8, copy=True)
    rgb = array[:, :, :3].copy().reshape(-1)
    if bits.size > rgb.size:
        raise CapacityError("Payload is too large for this image. Choose a larger PNG or a smaller payload.")
    rgb[:bits.size] = (rgb[:bits.size] & 0xFE) | bits
    array[:, :, :3] = rgb.reshape(image.height, image.width, 3)
    output = io.BytesIO()
    Image.fromarray(array).save(output, format="PNG", optimize=False)
    return output.getvalue()


def _extract_envelope(image_bytes: bytes) -> tuple[Image.Image, bytes]:
    image = _open_png(image_bytes)
    rgb = np.asarray(image, dtype=np.uint8)[:, :, :3].reshape(-1)
    if rgb.size < LENGTH_PREFIX.size * 8:
        raise InvalidStegoImageError("Image is too small to contain a StegoSafety payload.")
    prefix = np.packbits(rgb[:32] & 1, bitorder="big").tobytes()
    envelope_length = LENGTH_PREFIX.unpack(prefix)[0]
    max_embeddable = rgb.size // 8 - LENGTH_PREFIX.size
    if envelope_length < HEADER.size + AEAD_TAG_BYTES or envelope_length > max_embeddable:
        raise InvalidStegoImageError("No valid StegoSafety payload was found in this PNG.")
    end = 32 + envelope_length * 8
    if end > rgb.size:
        raise InvalidStegoImageError("The embedded payload is truncated.")
    envelope = np.packbits(rgb[32:end] & 1, bitorder="big").tobytes()
    if len(envelope) != envelope_length or envelope[:4] != MAGIC:
        raise InvalidStegoImageError("No supported StegoSafety payload was found in this PNG.")
    return image, envelope


def _extract_v2_envelope(image: Image.Image) -> bytes:
    rgb = np.asarray(image, dtype=np.uint8)[:, :, :3].reshape(-1)
    if rgb.size < 64:
        raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header.")
    sentinel = np.packbits(rgb[:32] & 1, bitorder="big").tobytes()
    if LENGTH_PREFIX.unpack(sentinel)[0] != V2_SENTINEL:
        raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header.")
    length_data = np.packbits(rgb[32:64] & 1, bitorder="big").tobytes()
    length = LENGTH_PREFIX.unpack(length_data)[0]
    maximum = rgb.size // 8 - 2 * LENGTH_PREFIX.size
    if length < HEADER.size + AEAD_TAG_BYTES or length > maximum:
        raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header.")
    end = 64 + length * 8
    if end > rgb.size:
        raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header: truncated V2 envelope.")
    envelope = np.packbits(rgb[64:end] & 1, bitorder="big").tobytes()
    if len(envelope) != length or envelope[:4] != MAGIC or envelope[4] != 2:
        raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header.")
    return envelope


def _embed_v2(image: Image.Image, envelope: bytes) -> bytes:
    frame = LENGTH_PREFIX.pack(V2_SENTINEL) + LENGTH_PREFIX.pack(len(envelope)) + envelope
    bits = np.unpackbits(np.frombuffer(frame, dtype=np.uint8), bitorder="big")
    array = np.array(image, dtype=np.uint8, copy=True)
    rgb = array[:, :, :3].copy().reshape(-1)
    if bits.size > rgb.size:
        raise CapacityError("Payload is too large for this image. Choose a larger PNG or a smaller payload.")
    rgb[:bits.size] = (rgb[:bits.size] & 0xFE) | bits
    array[:, :, :3] = rgb.reshape(image.height, image.width, 3)
    output = io.BytesIO()
    Image.fromarray(array).save(output, format="PNG", optimize=False)
    return output.getvalue()


def encode_png(image_bytes: bytes, payload: bytes, password: str, metadata: dict[str, Any] | None = None) -> tuple[bytes, dict[str, int]]:
    """Encrypt a payload, embed it in a PNG, and return PNG bytes plus usage stats."""
    image = _open_png(image_bytes)
    if not isinstance(payload, bytes):
        raise StegoSafetyError("Payload must be bytes.")
    plain = _make_plaintext(payload, metadata or {})
    required = HEADER.size + len(plain) + AEAD_TAG_BYTES
    available = _capacity_bytes(image) - LENGTH_PREFIX.size
    if required > available:
        raise CapacityError(f"Image capacity is {available} bytes, but this payload needs {required} bytes.")
    _password_bytes(password)
    salt, nonce = os.urandom(16), os.urandom(24)
    header = HEADER.pack(MAGIC, 2, KDF_ID_ARGON2ID, CIPHER_ID_XCHACHA20_POLY1305, 0,
                         salt, nonce, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM)
    key = _derive_key(password, salt, KDF_MEMORY_KIB, KDF_TIME_COST, KDF_PARALLELISM)
    envelope = header + aead_encrypt(plain, header, nonce, key)
    return _embed_v2(image, envelope), {
        "capacity_bytes": available, "envelope_bytes": len(envelope), "payload_bytes": len(payload),
    }


def decode_png(image_bytes: bytes, password: str) -> DecodedPayload:
    """Extract, authenticate, and decrypt a StegoSafety payload from a PNG."""
    try:
        _, envelope = _extract_envelope(image_bytes)
    except InvalidStegoImageError:
        image = _open_png(image_bytes)
        try:
            envelope = _extract_v2_envelope(image)
        except InvalidStegoImageError as exc:
            raise InvalidStegoImageError("Corrupt/ambiguous StegoSafety header: neither V1 nor V2 framing is valid.") from exc
    if len(envelope) < HEADER.size + AEAD_TAG_BYTES:
        raise InvalidStegoImageError("Embedded payload is incomplete.")
    try:
        (magic, version, kdf_id, cipher_id, flags, salt, nonce,
         memory_kib, time_cost, parallelism) = HEADER.unpack(envelope[:HEADER.size])
    except struct.error as exc:
        raise InvalidStegoImageError("Embedded payload header is invalid.") from exc
    if (magic != MAGIC or version not in (1, 2) or kdf_id != KDF_ID_ARGON2ID
            or cipher_id != CIPHER_ID_XCHACHA20_POLY1305 or flags != 0):
        raise InvalidStegoImageError("This StegoSafety payload version or algorithm is not supported.")
    header, ciphertext = envelope[:HEADER.size], envelope[HEADER.size:]
    try:
        key = _derive_key(password, salt, memory_kib, time_cost, parallelism)
        plaintext = aead_decrypt(ciphertext, header, nonce, key)
    except Exception as exc:
        raise DecryptionError("Unable to decrypt: incorrect passphrase or damaged/tampered payload.") from exc
    return _parse_plaintext(plaintext)


def inspect_png(image_bytes: bytes) -> dict[str, Any]:
    """Inspect PNG dimensions/capacity and check for a supported envelope marker."""
    image = _open_png(image_bytes)
    capacity = _capacity_bytes(image)
    rgb = np.asarray(image, dtype=np.uint8)[:, :, :3].reshape(-1)
    supported, envelope_length, detected_version = False, 0, None
    if rgb.size >= 32:
        prefix = np.packbits(rgb[:32] & 1, bitorder="big").tobytes()
        prefix_value = LENGTH_PREFIX.unpack(prefix)[0]
        if prefix_value == V2_SENTINEL and rgb.size >= 64:
            length_data = np.packbits(rgb[32:64] & 1, bitorder="big").tobytes()
            envelope_length = LENGTH_PREFIX.unpack(length_data)[0]
            offset = 64
            maximum = rgb.size // 8 - 2 * LENGTH_PREFIX.size
            expected_version = 2
        else:
            envelope_length = prefix_value
            offset = 32
            maximum = rgb.size // 8 - LENGTH_PREFIX.size
            expected_version = 1
        if HEADER.size <= envelope_length <= maximum and rgb.size >= offset + HEADER.size * 8:
            header_bytes = np.packbits(rgb[offset:offset + HEADER.size * 8] & 1, bitorder="big").tobytes()
            try:
                magic, version = struct.unpack(">4sB", header_bytes[:5])
                supported = magic == MAGIC and version == expected_version
                detected_version = version if supported else None
            except struct.error:
                supported = False
    return {
        "format": "PNG", "width": image.width, "height": image.height,
        "capacity_bytes": capacity, "supported_stegosafety_envelope_found": supported,
        "envelope_bytes": envelope_length if supported else None,
        "version": detected_version,
        "note": "This checks only for an ASCENT StegoSafety v1/v2 marker; it is not a general steganography detector.",
    }
