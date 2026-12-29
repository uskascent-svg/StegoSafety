# ASCENT StegoSafety

A browser-side encrypted image vault for hiding and recovering text, files, and multi-file bundles inside PNG images.

**Live application:** https://ascent-stegosafety.onrender.com  
**Source code:** https://github.com/uskascent-svg/StegoSafety

## What it does

- **Hide text:** encrypt a message and embed it in an opaque PNG.
- **Hide a file:** protect a single file of any format.
- **Hide multiple files:** package up to 50 files into a ZIP archive, then encrypt and embed it.
- **Extract:** recover text or download the original file / ZIP using the same passphrase and the exact PNG downloaded by StegoSafety.
- **Inspect PNG:** view image dimensions, estimated capacity, envelope size and whether the StegoSafety v1 marker is present.

## Security design

See [SECURITY.md](SECURITY.md) for the security policy, responsible-use guidance and known limitations.

- Argon2id passphrase-based key derivation (64 MiB memory, 3 iterations, one lane; random 16-byte salt).
- XChaCha20-Poly1305 authenticated encryption (random 24-byte nonce).
- Versioned envelope with bounded KDF parameters; the header is authenticated as AEAD additional data.
- RGB PNG least-significant-bit (LSB) embedding.
- NFC-normalized passphrase; minimum 12 characters and maximum 1024 UTF-8 bytes.
- Image, passphrase and secret payload are processed locally in the browser and are not submitted to an ASCENT API.
- The browser loads pinned libsodium and JSZip modules from jsDelivr, so a network connection to that CDN is required.

## Test coverage

GitHub Actions runs the automated test suite. The browser end-to-end coverage includes:

- Text encryption and extraction after a full page reload.
- Single-file encryption and byte-for-byte recovery.
- Multi-file ZIP bundle encryption and recovery.
- Wrong-passphrase rejection.
- Tampered-payload authentication failure.
- Compatibility between browser extraction and the Python v1 format.
- Verification that the browser does not POST the image, password or payload to an ASCENT API.

The latest extraction regression runs completed successfully:
- [Run 47 — extract form validation fix](https://github.com/uskascent-svg/StegoSafety/actions/runs/52162842169)
- [Run 48 — reload extraction regression](https://github.com/uskascent-svg/StegoSafety/actions/runs/52162846745)

Automated Chromium tests are not a substitute for testing on every mobile browser. Cross-device Android validation is still in progress.

## Limits and safe use

- PNG only; opaque images only in the browser app.
- Carrier limit: 15 MiB and 20 megapixels.
- Payload ceiling: 8 MiB; actual capacity depends on the carrier image dimensions.
- Preserve the exact downloaded PNG. Resizing, JPEG conversion, recompression, transparency changes or social-media processing can destroy embedded data.
- LSB steganography does not make a payload invisible to forensic analysis.
- Losing the passphrase means the payload cannot be recovered.
- This project has not undergone a formal independent cryptographic or steganographic audit. Do not treat it as a certified or production-audited security product.

## Local Python engine and API

The repository also retains a Python engine, CLI and FastAPI endpoints for local development and compatibility tests. The public browser app does not call these endpoints.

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

The API remains locked by default. Remote API use requires a bearer token plus TLS, rate limiting, request limits and a security review.

## Consent-based PNG task descriptors

The Hide tab includes a **Consent-based task descriptor** option. It embeds a structured, encrypted task manifest in the PNG using the existing v1 PNG engine. During extraction, the recipient sees a task preview and must explicitly approve it. The browser supports two built-in actions only: display a message, or download a new text note. The PNG does not execute code when opened in an ordinary image viewer.

The local Python recipient agent and packer are available in the `stegosafety_taskkit` package. See [INTEGRATION.md](INTEGRATION.md) for usage and limitations. Arbitrary shell commands, scripts, hidden execution and consent bypass are intentionally unsupported.
