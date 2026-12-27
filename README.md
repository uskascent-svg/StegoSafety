# ASCENT StegoSafety

A password-protected image vault. It encrypts text or a file with Argon2id-derived XChaCha20-Poly1305 keys, then embeds the authenticated ciphertext in a PNG using RGB least-significant-bit (LSB) steganography. Upload the generated PNG with the same password to recover the original information.

## Quick start (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
$env:STEGO_ALLOW_INSECURE_LOCAL = "true"
uvicorn stegosafety.api:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Choose **Hide information** to encrypt a message/file into a PNG, or **Extract information** to recover it with the same password.

## CLI

```powershell
stegosafety encode --image .\carrier.png --message "Secret message" --output .\stego.png
stegosafety decode --image .\stego.png
stegosafety inspect --image .\carrier.png
pytest -q
```

## Security design

- Argon2id derives a fresh 256-bit key from the user's password and a random per-image 16-byte salt.
- XChaCha20-Poly1305 provides authenticated encryption with a fresh 24-byte nonce.
- Salt, nonce, version and bounded KDF parameters are stored as non-secret envelope metadata inside the PNG.
- No hard-coded global encryption key, recipient key pairs, or signing-key setup is required.
- Passwords and plaintext are processed by the API server. Use this version locally or only on a server you trust; it is not end-to-end encrypted against the server operator.
- LSB steganography is not undetectable and can be destroyed by resizing, JPEG conversion, recompression or social-media processing. Preserve the output PNG unchanged.

## API

- GET /api/v1/health
- POST /api/v1/encode (multipart: image, password, and exactly one of message or payload)
- POST /api/v1/decode (multipart: image, password)
- POST /api/v1/inspect (multipart: image)

The API is locked by default. For loopback-only local development set `STEGO_ALLOW_INSECURE_LOCAL=true`. For remote use configure `STEGO_API_TOKEN` and send `Authorization: Bearer <token>`; do not expose publicly without TLS, rate limits, request limits and security review.

## Limits

PNG only; 15 MiB carrier upload; 20 million pixels; 4 MiB payload; 12-character minimum passphrase. There is no password recovery.

## Tests

`pytest -q` runs the cryptographic, image-capacity, extraction and API tests.

This is an initial MVP, not a formal cryptographic or steganographic audit. Do not use it to conceal malware, exfiltrate data, bypass monitoring or evade forensic investigation.