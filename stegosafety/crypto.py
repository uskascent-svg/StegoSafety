"""XChaCha20-Poly1305 wrapper using PyNaCl/libsodium."""
from __future__ import annotations

import ctypes
import ctypes.util

try:
    from nacl.bindings import (
        crypto_aead_xchacha20poly1305_ietf_decrypt as _nacl_decrypt,
        crypto_aead_xchacha20poly1305_ietf_encrypt as _nacl_encrypt,
    )
except ImportError:
    _nacl_encrypt = None
    _nacl_decrypt = None


def _system_sodium():
    library_name = ctypes.util.find_library("sodium")
    if not library_name:
        raise RuntimeError("PyNaCl is not installed and a system libsodium library was not found. Install requirements.txt.")
    lib = ctypes.cdll.LoadLibrary(library_name)
    if lib.sodium_init() < 0:
        raise RuntimeError("libsodium initialization failed")
    return lib


def _ctypes_aead(function_name: str, data: bytes, aad: bytes, nonce: bytes, key: bytes, decrypt: bool) -> bytes:
    lib = _system_sodium()
    fn = getattr(lib, function_name)
    ulonglong = ctypes.c_ulonglong
    fn.restype = ctypes.c_int
    if decrypt:
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ulonglong), ctypes.c_void_p,
                       ctypes.c_void_p, ulonglong, ctypes.c_void_p, ulonglong,
                       ctypes.c_void_p, ctypes.c_void_p]
    else:
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ulonglong), ctypes.c_void_p,
                       ulonglong, ctypes.c_void_p, ulonglong, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.c_void_p]
    out_len = ulonglong()
    output = ctypes.create_string_buffer(max(1, len(data) + (0 if decrypt else 16)))
    data_buf = ctypes.create_string_buffer(data, max(1, len(data)))
    aad_buf = ctypes.create_string_buffer(aad, max(1, len(aad)))
    nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
    key_buf = ctypes.create_string_buffer(key, len(key))
    if decrypt:
        rc = fn(output, ctypes.byref(out_len), None, data_buf, len(data), aad_buf, len(aad), nonce_buf, key_buf)
    else:
        rc = fn(output, ctypes.byref(out_len), data_buf, len(data), aad_buf, len(aad), None, nonce_buf, key_buf)
    if rc != 0:
        raise ValueError("Authenticated encryption operation failed")
    return output.raw[:out_len.value]


def encrypt(message: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
    if _nacl_encrypt is not None:
        return _nacl_encrypt(message, aad, nonce, key)
    return _ctypes_aead("crypto_aead_xchacha20poly1305_ietf_encrypt", message, aad, nonce, key, False)


def decrypt(ciphertext: bytes, aad: bytes, nonce: bytes, key: bytes) -> bytes:
    if _nacl_decrypt is not None:
        return _nacl_decrypt(ciphertext, aad, nonce, key)
    return _ctypes_aead("crypto_aead_xchacha20poly1305_ietf_decrypt", ciphertext, aad, nonce, key, True)
