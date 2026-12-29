# ASCENT StegoSafety — consent-based PNG task descriptors

A structured task descriptor is stored in the existing encrypted PNG payload format. The carrier, Argon2id key derivation and XChaCha20-Poly1305 authenticated encryption remain unchanged.

## Recipient safety model

- An ordinary image viewer never executes the descriptor.
- The task is encrypted as a regular StegoSafety file payload.
- The recipient deliberately opens the ASCENT web app or runs the local recipient agent, enters the passphrase, previews the task and explicitly approves it.
- Only two built-in actions are supported: display a message, or create/download a new text note.
- No shell, subprocess, eval, exec, script interpreter, persistence, autorun or arbitrary code path is present.

## Local CLI

Install with pip install -e ., then run:

    python -m stegosafety_taskkit.pack --carrier carrier.png --output task.png --task create_note --text "Review this project brief." --filename review.txt
    python -m stegosafety_taskkit.recipient_agent task.png --workspace ./recipient-workspace

The packer prompts for the passphrase without putting it in shell history or process arguments.

## Tests

Run pytest -q. The task tests validate schema, consent, allowlisting, size limits, traversal and overwrite protection. Existing PNG engine tests cover the encrypted encode/decode format.

## Deliberately unsupported

Arbitrary shell commands, arbitrary scripts, hidden execution, execution when a PNG is opened in a normal viewer, privilege escalation, persistence and consent bypass are not implemented.
