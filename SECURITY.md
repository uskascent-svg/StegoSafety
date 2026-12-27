# Security policy and limitations

This project is intended for legitimate personal, educational and enterprise privacy workflows.

- Never log passphrases, plaintext payloads, private keys or full ciphertext.
- Do not expose the API publicly without authentication, TLS, rate limiting and request-size limits.
- Do not promise that LSB steganography is undetectable. This implementation uses sequential RGB-channel LSB positions and is vulnerable to statistical steganalysis.
- Do not transform the output PNG through JPEG conversion, resizing or recompression; these operations can destroy the payload.
- The API has no user database, account model, persistent storage or background job isolation.
- A successful encode/decode round trip is a functional test, not proof of formal cryptographic or steganographic security.
- Report vulnerabilities privately to the project maintainer; do not include real secrets or sensitive payloads in issue reports.
