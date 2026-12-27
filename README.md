# ASCENT StegoSafety

A browser-side, password-protected image vault. It encrypts text or a file with an Argon2id-derived XChaCha20-Poly1305 key, then embeds the authenticated ciphertext in a PNG using RGB least-significant-bit (LSB) steganography. The same password and exact output PNG recover the original information.

## Use the web app

Open the live app: https://ascent-stegosafety.onrender.com Select one of the three modes:

- **Hide:** choose an opaque PNG, enter text or select a file, set one passphrase, and download the encrypted PNG.
- **Extract:** upload that exact PNG and enter the same passphrase. Text is displayed; files are downloaded with their original filename; ZIP bundles are downloaded as one archive.
- **Inspect PNG:** view dimensions, estimated payload capacity, envelope size and whether the StegoSafety v1 marker is present. Hide and Extract also report local Argon2id and total-processing timings. This is a format check, not a general steganography detector.

The browser performs key derivation, encryption/decryption, and pixel processing locally. The image, password and secret payload are not submitted to an ASCENT API. The static host serves the page and does not receive the form contents. The page loads pinned libsodium and JSZip bundles from jsDelivr; the browser therefore needs network access to that CDN for cryptographic functions.

## Cryptographic format

- Argon2id, 64 MiB memory, 3 iterations, one lane; 16-byte random salt.
- XChaCha20-Poly1305 authenticated encryption; 24-byte random nonce.
- Versioned envelope with KDF/cipher identifiers and bounded KDF parameters.
- The header is authenticated as AEAD additional data.
- No recipient key-pair, signing-key setup, global key, or account is required.
- NFC-normalized passphrase; minimum 12 characters; maximum 1024 UTF-8 bytes.

## Limits and compatibility

- PNG only; opaque images only in the browser app; 15 MiB carrier; 20 million pixels; 8 MiB payload ceiling (the carrier's actual LSB capacity may be lower). The browser accepts arbitrary single-file formats and up to 50 files in a compressed ZIP bundle, including PDF, Office documents, images, audio, video, JSON, CSV, source code and existing archives.
- Preserve the downloaded PNG unchanged. JPEG conversion, resizing, recompression, transparency transformations, and social-media processing may destroy embedded data.
- LSB steganography is not invisible to forensic analysis. Encryption protects confidentiality and integrity; it does not make the existence of a payload undetectable.
- Losing the passphrase means the payload cannot be recovered.
- Use a strong, unique passphrase. Do not use the tool to conceal malware, exfiltrate data, bypass monitoring, or evade forensic investigation.

## Local Python engine and API

The repository also retains the Python engine, CLI and FastAPI endpoints for local development and compatibility tests. The public browser app does not call these endpoints.

Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
pytest -q
```

Run the local API on loopback only:

```powershell
$env:STEGO_ALLOW_INSECURE_LOCAL = "true"
uvicorn stegosafety.api:app --host 127.0.0.1 --port 8000
```

- GET /api/v1/health
- POST /api/v1/encode
- POST /api/v1/decode
- POST /api/v1/inspect

The API remains locked by default. Remote API use requires a bearer token plus TLS, rate limiting, request limits and a security review. This MVP has not undergone a formal cryptographic or steganographic audit.
